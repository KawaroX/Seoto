//! Standard, single-peer WireGuard. The upstream pump starts on the first dial.
use super::{Endpoint, flag, integer, required, string};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use meow_common::ProxyAdapter;
use meow_proxy::{WireGuardAdapter, WireGuardConfig};
use serde_json::Value;
use std::{net::IpAddr, sync::Arc};

fn key(s: &str) -> Result<[u8; 32]> {
    let k: [u8; 32] = STANDARD
        .decode(s.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| anyhow!("invalid WireGuard key"))?;
    ensure!(k != [0; 32], "invalid WireGuard key");
    Ok(k)
}

fn addr(s: &str) -> Result<IpAddr> {
    if s.contains('/') {
        return Ok(s
            .parse::<ipnet::IpNet>()
            .map_err(|_| anyhow!("invalid tunnel CIDR"))?
            .addr());
    }
    s.parse().map_err(|_| anyhow!("invalid tunnel address"))
}

fn options(node: &Value, e: &Endpoint<'_>) -> Result<WireGuardConfig> {
    ensure!(
        node["peers"].is_null()
            && node["amnezia-wg-option"].is_null()
            && matches!(
                string(node, "ip-stack")?,
                None | Some("gvisor" | "smoltcp" | "")
            ),
        "unsupported WireGuard peer or stack options"
    );
    let ip = string(node, "ip")?
        .map(|s| match addr(s)? {
            IpAddr::V4(v) => Ok(v),
            _ => Err(anyhow!("expected IPv4")),
        })
        .transpose()?;
    let ipv6 = string(node, "ipv6")?
        .map(|s| match addr(s)? {
            IpAddr::V6(v) => Ok(v),
            _ => Err(anyhow!("expected IPv6")),
        })
        .transpose()?;
    ensure!(
        ip.is_some() || ipv6.is_some(),
        "missing WireGuard tunnel address"
    );
    let mtu = node.get("mtu").map(integer).transpose()?.unwrap_or(1408);
    ensure!(
        (640..=9000).contains(&mtu) && (ipv6.is_none() || mtu >= 1344),
        "invalid WireGuard MTU"
    );
    let reserved = match node.get("reserved") {
        Some(Value::String(s)) => Some(
            STANDARD
                .decode(s)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| anyhow!("invalid WireGuard reserved field"))?,
        ),
        Some(v) if !v.is_null() => Some(
            serde_json::from_value(v.clone())
                .map_err(|_| anyhow!("expected three reserved bytes"))?,
        ),
        _ => None,
    };
    let allowed_ips = match node.get("allowed-ips") {
        None => vec![],
        Some(v) => {
            let nets: Vec<ipnet::IpNet> = serde_json::from_value(v.clone())
                .map_err(|_| anyhow!("invalid WireGuard allowed-ips"))?;
            ensure!(!nets.is_empty(), "empty WireGuard allowed-ips");
            nets
        }
    };
    let dns: Vec<String> = match node.get("dns") {
        Some(v) => {
            serde_json::from_value(v.clone()).map_err(|_| anyhow!("invalid WireGuard DNS"))?
        }
        None => vec![],
    };
    let remote_dns_resolve = flag(node, "remote-dns-resolve", false)?;
    ensure!(
        !remote_dns_resolve || !dns.is_empty(),
        "WireGuard remote DNS requires dns"
    );
    Ok(WireGuardConfig {
        name: e.name.to_owned(),
        server: e.server.to_owned(),
        port: e.port,
        private_key: key(required(node, "private-key")?)?,
        public_key: key(required(node, "public-key")?)?,
        pre_shared_key: string(node, "pre-shared-key")?
            .filter(|s| !s.is_empty())
            .map(key)
            .transpose()?,
        reserved,
        ip,
        ipv6,
        allowed_ips,
        mtu: mtu as u16,
        udp: flag(node, "udp", true)?,
        persistent_keepalive: u16::try_from(
            node.get("persistent-keepalive")
                .map(integer)
                .transpose()?
                .unwrap_or(0),
        )
        .map_err(|_| anyhow!("invalid WireGuard keepalive"))?,
        remote_dns_resolve,
        dns,
    })
}

pub(super) fn build(node: &Value, e: Endpoint<'_>) -> Result<Arc<dyn ProxyAdapter>> {
    let adapter = WireGuardAdapter::new(options(node, &e)?)
        .map_err(|_| anyhow!("invalid WireGuard configuration"))?;
    Ok(Arc::new(adapter.with_dialer(e.dialer)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn validates_before_creating_a_session() {
        let e = Endpoint {
            name: "wg",
            server: "127.0.0.1",
            port: 51820,
            sni: "",
            skip_verify: false,
            dialer: Arc::new(super::super::DirectDialer),
        };
        let v = json!({"private-key": STANDARD.encode([1;32]),"public-key": STANDARD.encode([2;32]),"ip":"10.1.0.2/24","reserved":[2,3,4]});
        let c = options(&v, &e).unwrap();
        assert_eq!(c.ip.unwrap().to_string(), "10.1.0.2");
        assert_eq!(c.reserved, Some([2, 3, 4]));
        for (k, value) in [
            ("peers", json!([])),
            ("allowed-ips", json!([])),
            ("private-key", json!("sensitive")),
            ("reserved", json!([0, 0, 256])),
        ] {
            let mut test = v.clone();
            test[k] = value;
            assert!(options(&test, &e).is_err());
        }
    }
}

#[cfg(test)]
mod peer_tests;
