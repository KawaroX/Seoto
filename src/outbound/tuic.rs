//! TUIC v5. QUIC authentication, pooling and packet transport are supplied
//! by meow-proxy, including the selected UDP-capable dialer-proxy front.
use super::{Endpoint, flag, integer, required, string, vless};
use anyhow::{Result, anyhow, bail, ensure};
use meow_common::ProxyAdapter;
use meow_proxy::{
    TuicAdapter, TuicCongestionController as Congestion, TuicOptions, TuicUdpRelayMode as Relay,
};
use serde_json::Value;
use std::sync::Arc;

fn relay(node: &Value) -> Result<Relay> {
    let mode = string(node, "udp-relay-mode")?
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if flag(node, "udp-over-stream", false)? {
        ensure!(
            !node["udp-over-stream-version"].is_null()
                && integer(&node["udp-over-stream-version"])? == 2,
            "TUIC requires explicit UDP-over-stream version 2"
        );
        return Ok(Relay::UdpOverStream);
    }
    match mode.as_str() {
        "" | "native" => Ok(Relay::Native),
        "quic" => Ok(Relay::Quic),
        _ => bail!("unsupported TUIC UDP relay mode"),
    }
}

pub(super) fn build(node: &Value, e: Endpoint<'_>) -> Result<Arc<dyn ProxyAdapter>> {
    ensure!(
        string(node, "token")?.is_none_or(|s| s.is_empty()),
        "TUIC v4 token authentication is unsupported"
    );
    ensure!(
        node["version"].is_null() || integer(&node["version"])? == 5,
        "only TUIC v5 is supported"
    );
    // In this backend disabling SNI also disables certificate validation.
    // Never infer permission to disable verification from an SNI choice.
    let disable_sni = flag(node, "disable-sni", false)?;
    ensure!(
        !disable_sni || e.skip_verify,
        "TUIC cannot disable SNI while verifying the certificate"
    );
    ensure!(
        string(node, "client-fingerprint")?
            .is_none_or(|s| s.is_empty() || s.eq_ignore_ascii_case("none")),
        "unsupported TUIC client fingerprint"
    );
    for field in [
        "bbr-profile",
        "max-open-streams",
        "cwnd",
        "max-udp-relay-packet-size",
        "recv-window-conn",
        "recv-window",
        "max-datagram-frame-size",
    ] {
        ensure!(node[field].is_null(), "unsupported TUIC option {field}");
    }
    ensure!(
        !flag(node, "disable-mtu-discovery", false)?,
        "TUIC requires MTU discovery"
    );
    ensure!(
        !flag(node, "fast-open", false)?,
        "unsupported TUIC fast-open"
    );
    ensure!(
        node["request-timeout"].is_null() || integer(&node["request-timeout"])? == 10_000,
        "TUIC request timeout is fixed at 10000 ms"
    );
    let ip = string(node, "ip")?
        .filter(|v| !v.is_empty())
        .map(|s| {
            meow_common::metadata_ip_literal(s)
                .ok_or_else(|| anyhow!("TUIC ip must be a literal address"))
        })
        .transpose()?;
    let congestion_controller = match string(node, "congestion-controller")?
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "cubic" => Congestion::Cubic,
        "reno" | "new_reno" => Congestion::NewReno,
        "bbr" | "bbr2" | "bbr2_gcongestion" => Congestion::Bbr,
        "bbr_meta_v2" => Congestion::BbrMetaV2,
        _ => bail!("unsupported TUIC congestion controller"),
    };
    let heartbeat_interval = match &node["heartbeat-interval"] {
        Value::Null => None,
        value => {
            let ms = integer(value)?;
            ensure!(
                (100..=86_400_000).contains(&ms),
                "TUIC heartbeat interval out of range"
            );
            Some(ms)
        }
    };
    // TUIC always exposes its native UDP capability in mihomo, even when
    // a generic subscription converter writes udp: false.
    let _ = flag(node, "udp", true)?;
    let alpn = vless::strings(&node["alpn"])?;
    let options = TuicOptions {
        name: e.name.into(),
        server: e.server.into(),
        port: e.port,
        ip,
        uuid: required(node, "uuid")?.into(),
        password: required(node, "password")?.into(),
        sni: Some(e.sni.to_owned()),
        disable_sni,
        skip_cert_verify: e.skip_verify,
        alpn: (!alpn.is_empty()).then_some(alpn),
        congestion_controller,
        udp_relay_mode: relay(node)?,
        zero_rtt: flag(node, "reduce-rtt", false)?,
        heartbeat_interval,
    };
    let adapter = TuicAdapter::new(options, e.dialer.is_proxy().then_some(e.dialer))
        .map_err(|_| anyhow!("invalid TUIC v5 settings"))?;
    Ok(Arc::new(adapter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tuic_udp_relay_and_stream_versions() {
        assert_eq!(relay(&json!({})).unwrap(), Relay::Native);
        assert_eq!(
            relay(&json!({"udp-relay-mode":"quic"})).unwrap(),
            Relay::Quic
        );
        assert_eq!(
            relay(&json!({"udp-over-stream":true,"udp-over-stream-version":2})).unwrap(),
            Relay::UdpOverStream
        );
        assert!(relay(&json!({"udp-over-stream":true})).is_err());
        assert!(relay(&json!({"udp-over-stream":true,"udp-over-stream-version":1})).is_err());
        assert!(relay(&json!({"udp-relay-mode":"unknown"})).is_err());
    }
}
