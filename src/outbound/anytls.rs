//! AnyTLS sessions remain lazy. The vendored pool starts maintenance only
//! when a session has been opened and keeps the user's idle-session policy.
use super::{Endpoint, flag, integer, required, stream, string, vless};
use anyhow::{Result, anyhow, ensure};
use meow_common::ProxyAdapter;
use meow_proxy::{AnytlsAdapter, AnytlsPoolOptions, AnytlsTlsOptions};
use serde_json::Value;
use std::{sync::Arc, time::Duration};

fn pool(node: &Value) -> Result<AnytlsPoolOptions> {
    let defaults = AnytlsPoolOptions::default();
    let seconds = |key: &str, default| -> Result<Duration> {
        let value = &node[key];
        if value.is_null() {
            return Ok(default);
        }
        let n = integer(value)?;
        ensure!(
            n <= meow_common::MAX_DURATION_SECS,
            "AnyTLS pool duration too large"
        );
        Ok(if n == 0 {
            default
        } else {
            Duration::from_secs(n)
        })
    };
    let min_idle_sessions = match &node["min-idle-session"] {
        Value::Null => defaults.min_idle_sessions,
        n => integer(n)?.try_into()?,
    };
    ensure!(
        min_idle_sessions <= 64,
        "AnyTLS min-idle-session exceeds 64"
    );
    Ok(AnytlsPoolOptions {
        check_interval: seconds("idle-session-check-interval", defaults.check_interval)?,
        idle_timeout: seconds("idle-session-timeout", defaults.idle_timeout)?,
        min_idle_sessions,
        disable_reuse: flag(node, "disable-reuse", defaults.disable_reuse)?,
    })
}

pub(super) fn build(
    node: &Value,
    e: Endpoint<'_>,
    global_fp: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>> {
    ensure!(
        !flag(node, "disable-sni", false)?,
        "AnyTLS requires a TLS server name"
    );
    ensure!(
        matches!(string(node, "network")?, None | Some("" | "tcp")),
        "unsupported AnyTLS transport"
    );
    ensure!(
        node["alpn"].is_null() || node["alpn"].is_array(),
        "AnyTLS ALPN must be a list"
    );
    let options = AnytlsTlsOptions {
        sni: Some(e.sni.to_owned()),
        skip_cert_verify: e.skip_verify,
        fingerprint: string(node, "fingerprint")?.map(str::to_owned),
        name_cert_verify: string(node, "name-cert-verify")?.map(str::to_owned),
        client_fingerprint: stream::fingerprint(node, global_fp)?,
        alpn: vless::strings(&node["alpn"])?,
    };
    if let Some(fp) = &options.client_fingerprint {
        ensure!(
            meow_transport::tls::is_supported_fingerprint(fp),
            "unsupported AnyTLS client fingerprint"
        );
    }
    let mut adapter = AnytlsAdapter::new_with_options(
        e.name,
        e.server,
        e.port,
        required(node, "password")?,
        &options,
        pool(node)?,
        flag(node, "udp", false)?,
    )
    .map_err(|_| anyhow!("invalid AnyTLS settings"))?;
    if e.dialer.is_proxy() {
        adapter = adapter.with_dialer(e.dialer);
    }
    Ok(Arc::new(adapter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn anytls_pool_preserves_seconds_defaults_and_bounds() {
        let defaults = AnytlsPoolOptions::default();
        let parsed = pool(&json!({
            "idle-session-check-interval":0, "idle-session-timeout":120,
            "min-idle-session":3, "disable-reuse":true
        }))
        .unwrap();
        assert_eq!(parsed.check_interval, defaults.check_interval);
        assert_eq!(parsed.idle_timeout, Duration::from_secs(120));
        assert_eq!(parsed.min_idle_sessions, 3);
        assert!(parsed.disable_reuse);
        assert!(pool(&json!({"min-idle-session":65})).is_err());
        assert!(pool(&json!({"idle-session-timeout":u64::MAX})).is_err());
    }
}
