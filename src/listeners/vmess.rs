//! The top-level vmess-config describes a single local, plain TCP listener.
//! Keep credential parsing separate from subscription and outbound formats.
use super::address;
use anyhow::{Context, Result, anyhow, ensure};
use std::net::SocketAddr;

// Never derive Debug or Serialize for a credential-bearing configuration.
pub(crate) struct Config {
    pub addr: SocketAddr,
    pub username: String,
    pub uuid: [u8; 16],
}

impl Config {
    pub(crate) fn redacted(&self) -> String {
        // AlterID is mihomo's display default, not a request for legacy auth.
        let username = if super::private_user(&self.username) {
            "<redacted>"
        } else {
            &self.username
        };
        serde_json::json!({
            "Enable": true,
            "Listen": self.addr,
            "Users": [{"Username": username, "AlterID": 1}],
        })
        .to_string()
    }
}

fn hex(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|v| v as u8)
}

// Split separators before decoding. A '+' is literal, never a form space.
// Errors must not retain the raw URI, decoded UUID, or invalid UTF-8 bytes.
fn component(raw: &str) -> Result<String> {
    let mut input = raw.bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    while let Some(b) = input.next() {
        if b == b'%' {
            let mut digit = || {
                input
                    .next()
                    .and_then(hex)
                    .context("invalid vmess-config escape")
            };
            bytes.push((digit()? << 4) | digit()?);
        } else {
            ensure!(
                b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b),
                "invalid vmess-config userinfo"
            );
            bytes.push(b);
        }
    }
    let text = String::from_utf8(bytes).map_err(|_| anyhow!("invalid vmess-config UTF-8"))?;
    ensure!(
        !text.chars().any(char::is_control),
        "invalid vmess-config userinfo"
    );
    Ok(text)
}

pub(super) fn parse_uuid(text: &str) -> Result<[u8; 16]> {
    const INVALID: &str = "invalid vmess-config UUID";
    ensure!(text.len() == 36, INVALID);
    let mut raw = text.bytes();
    let mut uuid = [0; 16];
    for (i, byte) in uuid.iter_mut().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            ensure!(raw.next() == Some(b'-'), INVALID);
        }
        let mut digit = || raw.next().and_then(hex).context(INVALID);
        *byte = (digit()? << 4) | digit()?;
    }
    ensure!(uuid != [0; 16], INVALID);
    Ok(uuid)
}

// The username is public in both controller settings and connection metadata.
// Reject copying the secret into it, including an already escaped spelling.
fn exposes_uuid(name: &str, id: &str) -> bool {
    if name.len() < 32 {
        return false;
    }
    let compact = id.replace('-', "");
    let contains = |bytes: &[u8]| {
        bytes
            .windows(36)
            .any(|s| s.eq_ignore_ascii_case(id.as_bytes()))
            || bytes
                .windows(32)
                .any(|s| s.eq_ignore_ascii_case(compact.as_bytes()))
    };
    if contains(name.as_bytes()) {
        return true;
    }
    if !name.contains('%') {
        return false;
    }
    let mut decoded = Vec::with_capacity(name.len());
    let mut input = name.as_bytes();
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        if let (b'%', [a, b, tail @ ..]) = (byte, rest) {
            if let (Some(hi), Some(lo)) = (hex(*a), hex(*b)) {
                decoded.push((hi << 4) | lo);
                input = tail;
                continue;
            }
        }
        decoded.push(byte);
    }
    contains(&decoded)
}

pub(crate) fn parse(raw: &str, lan: bool) -> Result<Option<Config>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let (userinfo, endpoint) = raw
        .strip_prefix("vmess://")
        .and_then(|s| s.split_once('@'))
        .context("invalid vmess-config URI")?;
    let (name, secret) = userinfo
        .split_once(':')
        .context("missing vmess-config credentials")?;
    ensure!(
        (36..=108).contains(&secret.len()),
        "invalid vmess-config UUID"
    );
    let id = component(secret)?;
    let uuid = parse_uuid(&id)?;
    let username = component(name)?;
    ensure!(
        !exposes_uuid(&username, &id),
        "unsafe vmess-config username"
    );

    // Only a bare numeric endpoint is supported. In particular do not let a
    // URL parser discard a plugin, a transport query or a normalized path.
    let (host, port) = endpoint
        .rsplit_once(':')
        .context("missing vmess-config port")?;
    ensure!(
        port.bytes().all(|b| b.is_ascii_digit()),
        "invalid vmess-config port"
    );
    let port: u16 = port.parse().context("invalid vmess-config port")?;
    ensure!(port > 0, "zero vmess-config port");
    let host = if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ensure!(v6.contains(':'), "invalid vmess-config IPv6 literal");
        v6
    } else {
        ensure!(
            host.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "invalid vmess-config host"
        );
        host
    };
    let addr = SocketAddr::new(address(Some(host), lan)?, port);
    Ok(Some(Config {
        addr,
        username,
        uuid,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00112233-4455-4677-8899-aabbccddeeff";

    fn listener(endpoint: &str, lan: bool) -> Result<Config> {
        parse(&format!("vmess://:{ID}@{endpoint}"), lan)?.context("listener missing")
    }

    #[test]
    fn uuid_account_names_are_only_available_to_routing() {
        let name = "12345678-1234-4321-8765-000000000001";
        let config = parse(&format!("vmess://{name}:{ID}@:8000"), false)
            .unwrap()
            .unwrap();
        assert_eq!(config.username, name);
        let displayed = config.redacted();
        assert!(!displayed.contains(name) && !displayed.contains(ID));
        assert!(displayed.contains("<redacted>"));
    }

    #[test]
    fn empty_and_numeric_addresses_follow_lan_policy() {
        assert!(parse("", false).unwrap().is_none());
        for (endpoint, local, lan) in [
            (":8080", "127.0.0.1:8080", "0.0.0.0:8080"),
            ("0.0.0.0:8080", "127.0.0.1:8080", "0.0.0.0:8080"),
            ("[::]:65535", "[::1]:65535", "[::]:65535"),
            ("[::1]:8080", "[::1]:8080", "[::1]:8080"),
        ] {
            let config = listener(endpoint, false).unwrap();
            assert!(config.username.is_empty());
            assert_eq!(config.addr.to_string(), local);
            assert_eq!(listener(endpoint, true).unwrap().addr.to_string(), lan);
        }
        for endpoint in ["192.0.2.7:8080", "[2001:db8::7]:443"] {
            assert!(listener(endpoint, false).is_err());
            assert_eq!(listener(endpoint, true).unwrap().addr.to_string(), endpoint);
        }
    }

    #[test]
    fn public_view_has_only_listen_and_user_metadata() {
        let escaped = ID.to_ascii_uppercase().replace('-', "%2D");
        let c = parse(
            &format!("vmess://A+B%20%40%20C:{escaped}@127.0.0.1:8080"),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            c.uuid,
            0x00112233_4455_4677_8899_aabbccddeeff_u128.to_be_bytes()
        );
        let public: serde_json::Value = serde_json::from_str(&c.redacted()).unwrap();
        assert_eq!(
            public,
            serde_json::json!({
                "Enable": true, "Listen": "127.0.0.1:8080",
                "Users": [{"Username": "A+B @ C", "AlterID": 1}]
            })
        );
    }

    #[test]
    fn malformed_credentials_and_leaking_usernames_are_rejected_privately() {
        let escaped = ID.replace('-', "%2D");
        for userinfo in [
            String::new(),
            ID.into(),
            "alice:".into(),
            "alice:invalid".into(),
            "alice:00000000-0000-0000-0000-000000000000".into(),
            format!("alice:{}", ID.replace('-', "")),
            format!("alice:{}", ID.replacen("3-4", "-34", 1)),
            format!("alice:{}", ID.replace('a', "g")),
            format!("alice:{ID}x"),
            format!("alice:{ID}%"),
            format!("alice:{ID}%00"),
            format!("alice%0a:{ID}"),
            format!("bad%XY:{ID}"),
            format!("bad%FF:{ID}"),
            format!("prefix-{ID}:{ID}"),
            format!("%252{ID}:{ID}"),
            format!("{escaped}:{ID}"),
            format!("{}:{ID}", escaped.replace('%', "%25")),
            format!("{}:{ID}", ID.replace('-', "").to_ascii_uppercase()),
        ] {
            let error = parse(&format!("vmess://{userinfo}@127.0.0.1:80"), false)
                .err()
                .expect("invalid credential accepted");
            let rendered = format!("{error:#}");
            assert!(!rendered.contains(ID) && !rendered.contains(&escaped));
        }
    }

    #[test]
    fn reject_other_transports_links_and_non_numeric_endpoints() {
        assert!(parse(&format!("vless://u:{ID}@:80"), false).is_err());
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
            ":80?network=ws",
            ":80?alterId=1",
            ":80?",
            ":80#tag",
            ":80,81",
            ":80/../",
            "extra@:8080",
        ] {
            assert!(listener(endpoint, true).is_err(), "{endpoint}");
        }
    }
}
