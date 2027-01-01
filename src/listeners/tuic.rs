//! Top-level TUIC v5 listener. Certificate loading belongs to the server.
//! Neither the input nor the effective settings may be logged or serialized.
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt, net::SocketAddr, time::Duration};

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Config {
    pub(crate) enable: bool,
    listen: String,
    #[serde(deserialize_with = "read_users")]
    users: Vec<(String, String)>,
    certificate: String,
    private_key: String,
    ech_key: String,
    alpn: Vec<String>,
    max_idle_time: u64,
    authentication_timeout: u64,
    max_udp_relay_packet_size: usize,
    cwnd: u32,
    congestion_controller: String,
    mux_option: Option<Box<Mux>>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Mux {
    brutal: Brutal,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Brutal {
    enabled: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) addr: SocketAddr,
    pub(crate) users: Vec<([u8; 16], String)>,
    pub(crate) certificate: String,
    pub(crate) private_key: String,
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) idle: Duration,
    pub(crate) auth_timeout: Duration,
    pub(crate) max_udp: usize,
    pub(crate) cwnd: u32,
    pub(crate) congestion: String,
}

// Preserve every entry until UUID normalization. A map that silently kept
// the last duplicate could select a different credential after a reload.
fn read_users<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<(String, String)>, D::Error> {
    struct Users;
    impl<'de> de::Visitor<'de> for Users {
        type Value = Vec<(String, String)>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a TUIC user map")
        }
        fn visit_map<A: de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while let Some(entry) = map.next_entry()? {
                entries.push(entry);
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Users)
}

fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
    }
}

fn endpoint(raw: &str, lan: bool) -> Result<SocketAddr> {
    let (host, port) = raw.rsplit_once(':').context("missing TUIC port")?;
    ensure!(
        port.bytes().all(|b| b.is_ascii_digit()),
        "invalid TUIC port"
    );
    let port = port.parse::<u16>().context("invalid TUIC port")?;
    ensure!(port != 0, "zero TUIC port");
    let host = if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ensure!(v6.contains(':'), "invalid TUIC IPv6 literal");
        v6
    } else {
        ensure!(
            host.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "invalid TUIC host"
        );
        host
    };
    Ok(SocketAddr::new(super::address(Some(host), lan)?, port))
}

// Defaults apply to an enabled listener only. None of these values contain
// credentials, so the controller can use the same defaults as the server.
struct Transport<'a> {
    alpn: Vec<&'a str>,
    idle_ms: u64,
    auth_ms: u64,
    max_udp: usize,
    cwnd: u32,
    congestion: &'static str,
}

impl Config {
    fn transport(&self) -> Result<Transport<'_>> {
        let congestion = match self.congestion_controller.to_ascii_lowercase().as_str() {
            "" | "cubic" => "cubic",
            "new_reno" | "reno" => "new_reno",
            "bbr" => "bbr",
            _ => bail!("unsupported TUIC congestion controller"),
        };
        let mut alpn = Vec::new();
        let mut length = 0usize;
        for name in &self.alpn {
            ensure!((1..=255).contains(&name.len()), "invalid TUIC ALPN");
            length += 1 + name.len();
            ensure!(length <= u16::MAX as usize, "TUIC ALPN list too long");
            alpn.push(name.as_str());
        }
        if alpn.is_empty() {
            alpn.push("h3");
        }
        let idle_ms = match self.max_idle_time {
            0 => 15_000,
            ms => ms,
        };
        let auth_ms = match self.authentication_timeout {
            0 => 1_000,
            ms => ms,
        };
        ensure!(
            idle_ms.max(auth_ms) <= meow_common::MAX_DURATION_SECS * 1000,
            "TUIC timeout out of range"
        );
        // mihomo uses 1373 for both the default and the upper bound.
        let max_udp = match self.max_udp_relay_packet_size {
            0 => 1373,
            size => size.min(1373),
        };
        Ok(Transport {
            alpn,
            idle_ms,
            auth_ms,
            max_udp,
            cwnd: if self.cwnd == 0 { 32 } else { self.cwnd },
            congestion,
        })
    }

    pub(crate) fn parse(&self, lan: bool) -> Result<Option<Settings>> {
        if !self.enable {
            return Ok(None);
        }
        ensure!(self.ech_key.is_empty(), "TUIC server ECH is unsupported");
        ensure!(
            self.extra.values().all(empty),
            "unsupported TUIC server option"
        );
        if let Some(mux) = &self.mux_option {
            ensure!(
                !mux.brutal.enabled
                    && mux.brutal.extra.values().all(empty)
                    && mux.extra.values().all(empty),
                "unsupported TUIC server mux option"
            );
        }
        let addr = endpoint(&self.listen, lan)?;
        ensure!(
            !self.certificate.trim().is_empty() && !self.private_key.trim().is_empty(),
            "TUIC requires a certificate and private key"
        );
        ensure!(!self.users.is_empty(), "TUIC v5 requires users");
        let mut users = Vec::with_capacity(self.users.len());
        for (key, password) in &self.users {
            let id = super::vmess::parse_uuid(key).map_err(|_| anyhow!("invalid TUIC UUID"))?;
            ensure!(!password.is_empty(), "empty TUIC password");
            users.push((id, password.clone()));
        }
        users.sort_unstable_by_key(|(id, _)| *id);
        ensure!(
            users.windows(2).all(|w| w[0].0 != w[1].0),
            "duplicate TUIC UUID"
        );
        let t = self.transport()?;
        Ok(Some(Settings {
            addr,
            users,
            certificate: self.certificate.clone(),
            private_key: self.private_key.clone(),
            alpn: t.alpn.into_iter().map(|s| s.as_bytes().to_vec()).collect(),
            idle: Duration::from_millis(t.idle_ms),
            auth_timeout: Duration::from_millis(t.auth_ms),
            max_udp: t.max_udp,
            cwnd: t.cwnd,
            congestion: t.congestion.to_owned(),
        }))
    }

    pub(crate) fn redacted(&self) -> Value {
        let mut view = json!({
            "enable": false, "listen": "", "certificate": "", "private-key": "",
            "ech-key": "", "mux-option": {"brutal": {"enabled": false}}
        });
        if self.enable
            && endpoint(&self.listen, true).is_ok()
            && let Ok(t) = self.transport()
        {
            view["enable"] = json!(true);
            view["listen"] = json!(self.listen);
            view["max-idle-time"] = json!(t.idle_ms);
            view["authentication-timeout"] = json!(t.auth_ms);
            view["alpn"] = json!(t.alpn);
            view["max-udp-relay-packet-size"] = json!(t.max_udp);
            view["cwnd"] = json!(t.cwnd);
            if !self.congestion_controller.is_empty() {
                view["congestion-controller"] = json!(t.congestion);
            }
        }
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00112233-4455-4677-8899-aabbccddeeff";
    const OTHER: &str = "ffeeddcc-bbaa-4998-8877-665544332211";

    fn sample() -> Value {
        json!({
            "enable":true, "listen":"127.0.0.1:4433",
            "users":{(ID):"test-password"},
            "certificate":"private-certificate-path", "private-key":"private-key-path"
        })
    }

    fn config(value: Value) -> Config {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn disabled_view_has_no_residual_credentials() {
        let disabled = json!({
            "enable":false, "listen":"", "certificate":"", "private-key":"",
            "ech-key":"", "mux-option":{"brutal":{"enabled":false}}
        });
        for c in [Config::default(), config(json!({})), {
            let mut c = config(sample());
            c.enable = false;
            c
        }] {
            assert!(c.parse(false).unwrap().is_none());
            assert_eq!(c.redacted(), disabled);
        }
    }

    #[test]
    fn yaml_defaults_and_public_view() {
        let text = format!(
            "enable: true\nlisten: '127.0.0.1:4433'\nusers:\n  '{ID}': 'test-password'\n\
             certificate: |\n  CERTIFICATE-BODY\nprivate-key: |\n  PRIVATE-KEY-BODY\n\
             mux-option: {{brutal: {{enabled: false}}}}"
        );
        let c: Config = serde_saphyr::from_str(&text).unwrap();
        let s = c.parse(false).unwrap().unwrap();
        assert_eq!(s.addr.to_string(), "127.0.0.1:4433");
        assert_eq!(s.users.len(), 1);
        assert_eq!(
            s.users[0].0,
            0x00112233_4455_4677_8899_aabbccddeeff_u128.to_be_bytes()
        );
        assert!(s.users[0].1 == "test-password");
        assert!(s.certificate.contains("CERTIFICATE-BODY"));
        assert!(s.private_key.contains("PRIVATE-KEY-BODY"));
        assert_eq!(s.alpn, [b"h3".to_vec()]);
        assert_eq!(s.idle, Duration::from_millis(15000));
        assert_eq!(s.auth_timeout, Duration::from_millis(1000));
        assert_eq!(
            (s.max_udp, s.cwnd, s.congestion.as_str()),
            (1373, 32, "cubic")
        );
        assert_eq!(
            c.redacted(),
            json!({
                "enable":true, "listen":"127.0.0.1:4433", "certificate":"", "private-key":"",
                "ech-key":"", "mux-option":{"brutal":{"enabled":false}},
                "max-idle-time":15000, "authentication-timeout":1000, "alpn":["h3"],
                "max-udp-relay-packet-size":1373, "cwnd":32
            })
        );
    }

    #[test]
    fn effective_settings_normalize_users_defaults_and_aliases() {
        let mut raw = sample();
        raw["users"] = json!({(OTHER):"second", (ID):"test-password"});
        let original = config(raw.clone()).parse(false).unwrap().unwrap();
        assert!(original.users[0].0 < original.users[1].0);
        raw["users"] = json!({(ID.to_uppercase()):"test-password", (OTHER):"second"});
        raw["max-idle-time"] = json!(0);
        raw["authentication-timeout"] = json!(0);
        raw["max-udp-relay-packet-size"] = json!(0);
        raw["cwnd"] = json!(0);
        raw["alpn"] = json!([]);
        raw["congestion-controller"] = json!("cubic");
        raw["token"] = json!([]);
        assert!(original == config(raw.clone()).parse(false).unwrap().unwrap());
        raw["users"][OTHER] = json!("changed");
        assert!(original != config(raw.clone()).parse(false).unwrap().unwrap());
        for key in [
            "max-idle-time",
            "authentication-timeout",
            "max-udp-relay-packet-size",
            "cwnd",
        ] {
            raw[key] = json!(1);
        }
        let low = config(raw.clone()).parse(false).unwrap().unwrap();
        assert_eq!(low.idle, Duration::from_millis(1));
        assert_eq!(low.auth_timeout, Duration::from_millis(1));
        assert_eq!((low.max_udp, low.cwnd), (1, 1));
        raw["max-idle-time"] = json!(11111);
        raw["authentication-timeout"] = json!(257);
        raw["max-udp-relay-packet-size"] = json!(1800);
        raw["cwnd"] = json!(17);
        raw["alpn"] = json!(["custom", "h3"]);
        for (input, expected) in [
            ("bbr", "bbr"),
            ("reno", "new_reno"),
            ("new_reno", "new_reno"),
        ] {
            raw["congestion-controller"] = json!(input);
            let c = config(raw.clone());
            let s = c.parse(false).unwrap().unwrap();
            let view = c.redacted();
            assert_eq!(s.alpn, [b"custom".to_vec(), b"h3".to_vec()]);
            assert_eq!(s.idle, Duration::from_millis(11111));
            assert_eq!(s.auth_timeout, Duration::from_millis(257));
            assert_eq!(
                (s.max_udp, s.cwnd, s.congestion.as_str()),
                (1373, 17, expected)
            );
            assert_eq!(view["max-udp-relay-packet-size"], 1373);
            assert_eq!(view["cwnd"], 17);
            assert!(view.get("users").is_none());
        }
    }

    #[test]
    fn only_numeric_bind_addresses_follow_lan_policy() {
        let mut c = config(sample());
        for (listen, local, lan) in [
            (":443", "127.0.0.1:443", "0.0.0.0:443"),
            ("0.0.0.0:1", "127.0.0.1:1", "0.0.0.0:1"),
            ("[::]:65535", "[::1]:65535", "[::]:65535"),
            ("[::1]:80", "[::1]:80", "[::1]:80"),
        ] {
            c.listen = listen.into();
            assert_eq!(c.parse(false).unwrap().unwrap().addr.to_string(), local);
            assert_eq!(c.parse(true).unwrap().unwrap().addr.to_string(), lan);
        }
        for listen in [
            "192.0.2.1:443",
            "[2001:db8::1]:443",
            "[::ffff:192.0.2.1]:443",
        ] {
            c.listen = listen.into();
            assert!(c.parse(false).is_err());
            assert!(c.parse(true).is_ok());
        }
        for listen in [
            "",
            "localhost:443",
            ":0",
            ":65536",
            ":+1",
            ":80/",
            "::1:443",
            "[1.2.3.4]:80",
            "127.0.0.1",
        ] {
            c.listen = listen.into();
            assert!(c.parse(true).is_err());
        }
    }

    #[test]
    fn unsupported_features_and_malformed_inputs_fail_privately() {
        // A Value would already have discarded an exactly repeated map key.
        let raw = format!(
            r#"{{"enable":true,"listen":":443","certificate":"x","private-key":"y","users":{{"{ID}":"a","{ID}":"b"}}}}"#
        );
        let duplicate: Config = serde_json::from_str(&raw).unwrap();
        assert!(duplicate.parse(false).is_err());
        for (key, bad) in [
            ("users", json!({})),
            ("users", json!({(ID):""})),
            ("users", json!({"not-an-id":"test-password"})),
            (
                "users",
                json!({"00000000-0000-0000-0000-000000000000":"test-password"}),
            ),
            (
                "users",
                json!({(ID):"test-password", (ID.to_uppercase()):"second"}),
            ),
            ("certificate", json!(" ")),
            ("private-key", json!("")),
            ("ech-key", json!("secret-material")),
            ("token", json!(["secret-material"])),
            ("congestion-controller", json!("unsupported")),
            ("max-idle-time", json!(u64::MAX)),
            ("authentication-timeout", json!(u64::MAX)),
            ("mux-option", json!({"brutal":{"enabled":true}})),
            ("mux-option", json!({"padding":true})),
            ("alpn", json!([""])),
            ("alpn", json!(["x".repeat(256)])),
            ("alpn", json!(vec!["x".repeat(255); 256])),
        ] {
            let mut raw = sample();
            raw[key] = bad;
            let c = config(raw);
            let err = c.parse(false).err().expect("invalid input accepted");
            let rendered = format!("{err:#} {}", c.redacted());
            for secret in [
                ID,
                "test-password",
                "private-certificate-path",
                "private-key-path",
                "secret-material",
            ] {
                assert!(!rendered.contains(secret));
            }
        }
        for (field, bad) in [
            ("users", json!([ID])),
            ("users", json!({(ID):7})),
            ("cwnd", json!(-1)),
            ("max-udp-relay-packet-size", json!(-1)),
            ("max-idle-time", json!(-1)),
            ("authentication-timeout", json!(-1)),
        ] {
            let mut value = sample();
            value[field] = bad;
            assert!(serde_json::from_value::<Config>(value).is_err());
        }
    }
}
