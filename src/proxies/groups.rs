//! Group definitions are resolved after provider expansion, in dependency order.
//! A new generation owns immutable member lists, including provider members.
use super::{Check, Group};
use anyhow::{Result, bail, ensure};
use meow_common::{GroupDisplay, Proxy};
use meow_proxy::{
    FallbackGroup, LbStrategy, LoadBalanceGroup, RelayGroup, SelectorGroup, UrlTestGroup, health,
};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum Status {
    Text(String),
    Code(u16),
}

/// Some subscriptions quote these integer overrides. Do not truncate a
/// fraction, wrap a negative count, or silently accept an invalid timeout.
pub(super) fn number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Number {
        Value(u32),
        Text(String),
    }
    Option::<Number>::deserialize(d)?
        .map(|n| match n {
            Number::Value(n) => Ok(n),
            Number::Text(n) => n.parse().map_err(serde::de::Error::custom),
        })
        .transpose()
}

impl Group {
    pub(super) fn assemble(
        self,
        members: Vec<Arc<dyn Proxy>>,
        checks: &mut Vec<Check>,
    ) -> Result<Arc<dyn Proxy>> {
        let display = GroupDisplay {
            hidden: self.hidden.unwrap_or_default(),
            icon: self.icon.unwrap_or_default(),
        };
        let disable_udp = self.disable_udp.unwrap_or(false);
        match self.kind.as_str() {
            "select" => {
                return Ok(Arc::new(
                    SelectorGroup::new(&self.name, members)
                        .with_udp_disabled(disable_udp)
                        .with_display(display),
                ));
            }
            "relay" => {
                ensure!(members.len() >= 2, "relay group requires at least two hops");
                return Ok(Arc::new(
                    RelayGroup::new(&self.name, members)
                        .with_display(display)
                        .with_udp_disabled(disable_udp),
                ));
            }
            "url-test" | "fallback" | "load-balance" => {}
            _ => bail!("unsupported group type"),
        }
        let url = self
            .url
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
        ensure!(health::is_valid_probe_url(&url), "bad health check URL");
        let status = match self.expected_status {
            Some(Status::Code(code)) => code.to_string(),
            Some(Status::Text(text)) => text,
            None => String::new(),
        };
        if !status.is_empty() {
            health::validate_expected_status(&status).map_err(anyhow::Error::msg)?
        }
        let seconds = self.interval.unwrap_or(300);
        let millis = self.timeout.filter(|&n| n != 0).unwrap_or(5000);
        let failures = self.max_failed_times.unwrap_or(0);
        ensure!(
            seconds <= meow_common::MAX_DURATION_SECS && millis <= 300_000,
            "bad probe timing"
        );
        // The same timeout bounds an active probe and the passive dial
        // failure window. Disabling periodic probes leaves tracking enabled.
        let group: Arc<dyn Proxy> = match self.kind.as_str() {
            "fallback" => Arc::new(
                FallbackGroup::new(&self.name, members)
                    .with_failure_policy(failures, millis)
                    .with_runtime_options(url, status, None)
                    .with_udp_disabled(disable_udp)
                    .with_display(display),
            ),
            "load-balance" => {
                let strategy = match self.strategy.as_deref().unwrap_or_default() {
                    "" | "consistent-hashing" => LbStrategy::ConsistentHashing,
                    "round-robin" => LbStrategy::RoundRobin,
                    "sticky-sessions" => LbStrategy::StickySessions,
                    _ => bail!("unknown load-balance strategy"),
                };
                Arc::new(
                    LoadBalanceGroup::new(&self.name, members, strategy)
                        .with_failure_policy(failures, millis)
                        .with_test_url(url)
                        .with_expected_status(status)
                        .with_udp_disabled(disable_udp)
                        .with_display(display),
                )
            }
            _ => Arc::new(
                UrlTestGroup::new(&self.name, members, self.tolerance.unwrap_or(0))
                    .with_failure_policy(failures, millis)
                    .with_runtime_options(url, status, None)
                    .with_udp_disabled(disable_udp)
                    .with_display(display),
            ),
        };
        if seconds != 0 {
            checks.push(Check {
                group: group.clone(),
                interval: Duration::from_secs(seconds),
                timeout: Duration::from_millis(u64::from(millis)),
                lazy: self.lazy.unwrap_or(true),
            });
        }
        Ok(group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, engine::Profile};
    use meow_common::{
        AdapterType, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
        ProxyPacketConn,
    };
    use serde_json::{Value, json};
    use std::path::Path;

    async fn load(groups: Value) -> Result<(Arc<Engine>, Vec<Check>)> {
        let mut profile: Profile = serde_json::from_value(json!({
            "proxies": [
                {"name":"A", "type":"socks5", "server":"127.0.0.1", "port":20001, "udp":false},
                {"name":"B", "type":"socks5", "server":"127.0.0.1", "port":20002, "udp":true}
            ],
            "proxy-groups":groups,
            "rules":["MATCH,DIRECT"]
        }))?;
        Engine::load(&mut profile, Path::new("."), true).await
    }

    struct Failing(ProxyHealth);

    #[async_trait::async_trait]
    impl ProxyAdapter for Failing {
        fn name(&self) -> &str {
            "A"
        }
        fn addr(&self) -> &str {
            ""
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
        }
        fn support_udp(&self) -> bool {
            true
        }
        fn health(&self) -> &ProxyHealth {
            &self.0
        }
        async fn dial_tcp(&self, _: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            Err(MeowError::Proxy("unexpected EOF".into()))
        }
        async fn dial_udp(&self, _: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            Err(MeowError::UdpNotSupported)
        }
    }

    #[tokio::test]
    async fn automatic_group_failure_policy_tracks_user_dials_without_a_probe_task() {
        for kind in ["url-test", "fallback", "load-balance"] {
            for (limit, threshold) in [(json!(0), 5), (json!(1), 2), (json!("3"), 3)] {
                let spec: Group = serde_json::from_value(json!({
                    "name":"g", "type":kind, "interval":0, "proxies":["A"],
                    "max-failed-times":limit, "timeout":"5000"
                }))
                .unwrap();
                let member = super::super::Leaf::plain(Failing(ProxyHealth::new()));
                let mut checks = vec![];
                let group = spec.assemble(vec![member.clone()], &mut checks).unwrap();
                assert!(checks.is_empty());
                for i in 1..=threshold {
                    assert!(group.dial_tcp(&Metadata::default()).await.is_err());
                    assert_eq!(member.alive(), i < threshold, "{kind}, failure {i}");
                }
            }
        }
    }

    #[tokio::test]
    async fn automatic_group_failure_policy_validates_numbers_and_probe_timeout() {
        let (_, checks) = load(json!([
            {"name":"g","type":"fallback","proxies":["A"],"timeout":"275"},
            {"name":"defaults","type":"url-test","proxies":["A"],"timeout":0},
        ]))
        .await
        .unwrap();
        assert_eq!(checks[0].timeout, Duration::from_millis(275));
        assert_eq!(checks[1].timeout, Duration::from_secs(5));
        for invalid in [json!(-1), json!(1.5), json!("no"), json!(4294967296_u64)] {
            for field in ["max-failed-times", "timeout"] {
                let mut spec = json!({"name":"g","type":"fallback","proxies":["A"]});
                spec[field] = invalid.clone();
                assert!(
                    load(json!([spec])).await.is_err(),
                    "{field} accepted {invalid}"
                );
            }
        }
        assert!(
            load(json!([
                {"name":"g","type":"fallback","proxies":["A"],"timeout":300001}
            ]))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn balance_strategies_respect_health_udp_and_non_committing_peeks() {
        let (e, checks) = load(json!([
            {"name":"rr","type":"load-balance","strategy":"round-robin","proxies":["A","B"],
                "interval":120, "lazy":true, "expected-status":204},
            {"name":"hash","type":"load-balance","proxies":["A","B"],"interval":0},
            {"name":"sticky","type":"load-balance","strategy":"sticky-sessions","proxies":["A","B"],"interval":0},
            {"name":"tcp","type":"load-balance","proxies":["A","B"],"interval":0,"disable-udp":true},
        ])).await.unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].interval, Duration::from_secs(120));
        assert!(checks[0].lazy);
        assert_eq!(e.map["rr"].expected_status(), Some("204"));
        let mut m = Metadata {
            src_ip: Some("192.0.2.8".parse().unwrap()),
            host: "a.example.co.uk".into(),
            ..Default::default()
        };
        let pick = |name: &str, m: &Metadata, commit: bool| {
            e.map[name]
                .unwrap_proxy(m, commit)
                .unwrap()
                .name()
                .to_owned()
        };
        assert_eq!(pick("rr", &m, false), "A");
        assert_eq!(pick("rr", &m, false), "A");
        assert_eq!(e.map["rr"].usage_generation(), 0);
        assert_eq!(pick("rr", &m, true), "A");
        assert_eq!(pick("rr", &m, true), "B");
        assert_eq!(e.map["rr"].usage_generation(), 2);
        let hash = pick("hash", &m, true);
        let sticky = pick("sticky", &m, true);
        m.host = "b.example.co.uk".into();
        m.src_port = 54321;
        assert_eq!(pick("hash", &m, true), hash);
        assert_eq!(pick("sticky", &m, true), sticky);
        e.map[sticky.as_str()].health().set_alive(false);
        let failover = pick("sticky", &m, true);
        assert_ne!(failover, sticky);
        e.map[sticky.as_str()].health().set_alive(true);
        assert_eq!(pick("sticky", &m, true), failover);
        m.network = Network::Udp;
        for group in ["rr", "hash", "sticky"] {
            assert_eq!(pick(group, &m, true), "B");
        }
        assert!(!e.map["tcp"].support_udp());
    }

    #[tokio::test]
    async fn disabled_udp_is_enforced_on_selection_peeks_and_nested_dials() {
        let udp = Metadata {
            network: Network::Udp,
            ..Default::default()
        };
        for kind in ["select", "url-test", "fallback", "load-balance"] {
            let (e, _) = load(json!([
                {"name":"disabled","type":kind,"proxies":["B"],"disable-udp":true},
                {"name":"outer","type":"select","proxies":["disabled"]},
                {"name":"enabled","type":kind,"proxies":["B"],"disable-udp":false}
            ]))
            .await
            .unwrap();
            assert!(e.map["enabled"].support_udp());
            let inner = &e.map["disabled"];
            for touch in [false, true] {
                assert!(inner.unwrap_proxy(&udp, touch).is_none());
            }
            assert!(inner.unwrap_proxy(&Metadata::default(), false).is_some());
            for name in ["disabled", "outer"] {
                let group = &e.map[name];
                assert!(!group.support_udp());
                assert!(matches!(
                    group.dial_udp(&udp).await,
                    Err(meow_common::MeowError::UdpNotSupported)
                ));
                assert!(group.alive());
            }
        }
    }

    #[tokio::test]
    async fn relay_rejects_invalid_graphs_and_unsupported_udp_routes() {
        for group in [
            json!({"name":"g","type":"relay","proxies":["A"]}),
            json!({"name":"g","type":"relay","proxies":["A","g"]}),
            json!({"name":"g","type":"load-balance","strategy":"unknown","proxies":["A","B"]}),
        ] {
            assert!(load(json!([group])).await.is_err());
        }
        let (e, checks) = load(json!([
            {"name":"chain","type":"relay","proxies":["A","B"]},
            {"name":"one","type":"relay","proxies":["DIRECT","B"]},
            {"name":"tcp","type":"relay","proxies":["DIRECT","B"],"disable-udp":true},
            {"name":"nested","type":"relay","proxies":["DIRECT","tcp"]}
        ]))
        .await
        .unwrap();
        assert!(checks.is_empty());
        assert!(!e.map["chain"].support_udp());
        assert!(e.map["one"].support_udp());
        assert!(!e.map["tcp"].support_udp());
        assert!(!e.map["nested"].support_udp());
        assert!(e.map["chain"].selection().is_none());
        assert!(matches!(
            e.map["chain"]
                .dial_udp(&Metadata {
                    network: Network::Udp,
                    ..Default::default()
                })
                .await,
            Err(meow_common::MeowError::UdpNotSupported)
        ));
    }
}
