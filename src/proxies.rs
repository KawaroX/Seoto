mod groups;
use crate::outbound;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn,
};
use meow_proxy::{
    DirectAdapter, RejectAdapter, SelectorGroup,
    dialer::{DialerTarget, ProxyRegistry},
    health,
};
use serde::Deserialize;
use serde_json::Value;
use smol_str::SmolStr;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

pub type Map = HashMap<SmolStr, Arc<dyn Proxy>>;
struct Leaf {
    inner: Arc<dyn ProxyAdapter>,
    via: Option<DialerTarget>,
    datagram: bool,
}
impl Leaf {
    fn plain(adapter: impl ProxyAdapter + 'static) -> Arc<dyn Proxy> {
        Arc::new(Self {
            inner: Arc::new(adapter),
            via: None,
            datagram: false,
        })
    }
}
#[async_trait]
impl ProxyAdapter for Leaf {
    fn prepare_ech(&self) -> Option<futures::future::BoxFuture<'static, ()>> {
        self.inner.prepare_ech()
    }
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn addr(&self) -> &str {
        self.inner.addr()
    }
    fn adapter_type(&self) -> AdapterType {
        self.inner.adapter_type()
    }
    fn support_udp(&self) -> bool {
        self.inner.support_udp()
    }
    fn health(&self) -> &ProxyHealth {
        self.inner.health()
    }
    fn reset_sessions(&self) {
        self.inner.reset_sessions()
    }
    fn client_fingerprint(&self) -> Option<&str> {
        self.inner.client_fingerprint()
    }
    fn dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        self.via.as_ref()?.resolve()
    }
    fn dialer_hop(&self, _: &Metadata) -> Option<Arc<dyn Proxy>> {
        self.dialer_front()
    }
    fn has_configured_dialer(&self) -> bool {
        self.via.is_some()
    }
    fn dialer_hop_network(&self, flow: Network) -> Network {
        if self.adapter_type() == AdapterType::Shadowsocks {
            flow
        } else if self.datagram {
            Network::Udp
        } else {
            Network::Tcp
        }
    }
    async fn dial_tcp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        // A nested selector may choose a reject adapter. A sink that accepts
        // all bytes must not cause a successful CONNECT or SOCKS handshake.
        if matches!(
            self.adapter_type(),
            AdapterType::Reject | AdapterType::RejectDrop
        ) {
            return Err(meow_common::MeowError::Proxy("rejected by policy".into()));
        }
        self.inner.dial_tcp(m).await
    }
    async fn dial_udp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        if matches!(
            self.adapter_type(),
            AdapterType::Reject | AdapterType::RejectDrop
        ) {
            return Err(meow_common::MeowError::Proxy("rejected by policy".into()));
        }
        self.inner.dial_udp(m).await
    }
    async fn connect_over(
        &self,
        s: Box<dyn ProxyConn>,
        m: &Metadata,
    ) -> meow_common::Result<Box<dyn ProxyConn>> {
        self.inner.connect_over(s, m).await
    }
}
impl Proxy for Leaf {
    fn alive(&self) -> bool {
        self.health().alive()
    }
    fn alive_for_url(&self, _: &str) -> bool {
        self.alive()
    }
    fn last_delay(&self) -> u16 {
        self.health().last_delay()
    }
    fn last_delay_for_url(&self, _: &str) -> u16 {
        self.last_delay()
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.health().delay_history()
    }
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        self.via.is_some() && !self.support_udp()
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Group {
    pub(crate) name: SmolStr,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    pub(crate) proxies: Vec<SmolStr>,
    url: Option<String>,
    interval: Option<u64>,
    #[serde(default, deserialize_with = "groups::number")]
    timeout: Option<u32>,
    #[serde(default, deserialize_with = "groups::number")]
    max_failed_times: Option<u32>,
    tolerance: Option<u16>,
    lazy: Option<bool>,
    expected_status: Option<groups::Status>,
    strategy: Option<String>,
    hidden: Option<bool>,
    icon: Option<Box<str>>,
    disable_udp: Option<bool>,
    #[serde(flatten)]
    pub(crate) sources: crate::providers::Sources,
}
pub struct Check {
    group: Arc<dyn Proxy>,
    interval: Duration,
    timeout: Duration,
    lazy: bool,
}

impl Check {
    pub async fn run(self) {
        let group = self.group;
        let Some(wake) = group.probe_wake() else {
            return;
        };
        let Some(url) = group.test_url() else { return };
        let mut last = 0;
        loop {
            if self.lazy && last == group.usage_generation() {
                group.set_lazy_wake(true);
                if last == group.usage_generation() {
                    wake.notified().await
                }
                group.set_lazy_wake(false);
            }
            last = group.usage_generation();
            let probes = group
                .member_proxies()
                .unwrap_or_default()
                .into_iter()
                .map(|p| (p.name().to_owned(), p))
                .collect();
            health::probe_many_bounded(
                probes,
                url,
                group.expected_status().filter(|x| !x.is_empty()),
                self.timeout,
                4,
            )
            .await;
            // Throttle repeated failures. The group can still wake early when
            // its chosen path dies, without polling unused groups.
            let start = tokio::time::Instant::now();
            tokio::select! {
                _ = tokio::time::sleep_until(start + self.interval) => {},
                _ = wake.notified() => {
                    let earliest = start + self.interval.min(Duration::from_secs(5));
                    if tokio::time::Instant::now() < earliest {
                        tokio::time::sleep_until(earliest).await;
                    }
                    last = u64::MAX;
                }
            }
        }
    }
}

fn validate_edges(map: &Map) -> Result<()> {
    fn visit<'a>(
        key: &'a str,
        map: &'a Map,
        seen: &mut HashSet<&'a str>,
        path: &mut HashSet<&'a str>,
    ) -> Result<()> {
        if seen.contains(key) {
            return Ok(());
        }
        ensure!(
            path.len() < 64 && path.insert(key),
            "cyclic or excessively deep proxy graph"
        );
        let p = &map[key];
        if p.has_configured_dialer() {
            let hop = p.dialer_front().context("missing dialer-proxy")?;
            visit(
                map.get_key_value(hop.name()).context("unknown dialer")?.0,
                map,
                seen,
                path,
            )?;
        }
        for item in p.members().unwrap_or_default() {
            visit(
                map.get_key_value(item.as_str())
                    .context("unknown group member")?
                    .0,
                map,
                seen,
                path,
            )?;
        }
        path.remove(key);
        seen.insert(key);
        Ok(())
    }
    let (mut seen, mut path) = (HashSet::new(), HashSet::new());
    for key in map.keys() {
        visit(key, map, &mut seen, &mut path)?
    }
    Ok(())
}

pub struct Graph {
    pub map: Arc<Map>,
    pub checks: Vec<Check>,
    pub registry: ProxyRegistry,
    pub keys: HashMap<SmolStr, [u8; 32]>,
}
#[derive(Clone, Copy)]
pub enum Reuse<'a> {
    All(&'a crate::Engine),
    DirectH3(&'a crate::Engine),
}

pub fn build(
    nodes: Vec<Value>,
    groups: Vec<Group>,
    fp: Option<&str>,
    ech: &Arc<outbound::EchDns>,
    slot: meow_dns::ResolverSlot,
    policy: meow_common::DirectPolicyCell,
    previous: Option<Reuse<'_>>,
) -> Result<Graph> {
    let registry = ProxyRegistry::default();
    let mut keys = HashMap::new();
    let mut map = Map::new();
    let mut checks = vec![];
    map.insert(
        "DIRECT".into(),
        Leaf::plain(
            DirectAdapter::new()
                .with_resolver_slot(slot)
                .with_direct_policy(policy),
        ),
    );
    map.insert("REJECT".into(), Leaf::plain(RejectAdapter::new(false)));
    map.insert("REJECT-DROP".into(), Leaf::plain(RejectAdapter::new(true)));
    let mut order = vec![SmolStr::new_static("DIRECT")];
    for (i, node) in nodes.into_iter().enumerate() {
        // An adapter with named dialers must bind to this generation's registry.
        // Plain adapters can retain their existing transports and health state.
        // Verge may explicitly spell out DIRECT on every H3 node. Match
        // outbound::build exactly: it creates a stateless DirectDialer for
        // all three forms. Only a named front holds a generation registry.
        if let Some(name) = node["name"].as_str().filter(|_| {
            node["dialer-proxy"].is_null()
                || matches!(node["dialer-proxy"].as_str(), Some("" | "DIRECT"))
        }) {
            use sha2::Digest;
            let key: [u8; 32] = sha2::Sha256::digest(serde_json::to_vec(&(&node, fp))?).into();
            keys.insert(name.into(), key);
            let prior = match previous {
                Some(Reuse::All(old)) => Some(old),
                Some(Reuse::DirectH3(old))
                    if node["type"] == "vless"
                        && node["network"] == "xhttp"
                        && node["skip-cert-verify"] != true
                        && (node["alpn"] == "h3" || node["alpn"][0] == "h3")
                        && node["ech-opts"]["enable"] == true =>
                {
                    Some(old)
                }
                _ => None,
            };
            if let Some(old) = prior.filter(|old| old.keys.get(name) == Some(&key)) {
                ensure!(
                    map.insert(name.into(), old.map[name].clone()).is_none(),
                    "duplicate proxy name"
                );
                order.push(name.into());
                continue;
            }
        }
        let inner = outbound::build(&node, &registry, fp, ech)
            .with_context(|| format!("node #{}", i + 1))?;
        let name = SmolStr::new(inner.name());
        let via = node["dialer-proxy"]
            .as_str()
            .filter(|s| !s.is_empty() && *s != "DIRECT")
            .map(|v| DialerTarget::new(v, &registry));
        let datagram = matches!(node["type"].as_str(), Some("hysteria2" | "hy2" | "tuic"))
            || node["alpn"] == "h3"
            || node["alpn"][0] == "h3";
        order.push(name.clone());
        ensure!(
            map.insert(
                name,
                Arc::new(Leaf {
                    inner,
                    via,
                    datagram
                })
            )
            .is_none(),
            "duplicate proxy name"
        );
    }
    order.extend(groups.iter().map(|g| g.name.clone()));
    let mut pending = groups;
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = vec![];
        for g in pending {
            ensure!(!g.proxies.is_empty(), "empty group");
            ensure!(
                !g.name.is_empty() && !map.contains_key(&g.name),
                "empty or duplicate group name"
            );
            let Some(members) = g
                .proxies
                .iter()
                .map(|name| map.get(name).cloned())
                .collect::<Option<Vec<_>>>()
            else {
                next.push(g);
                continue;
            };
            let name = g.name.clone();
            let proxy = g.assemble(members, &mut checks)?;
            map.insert(name, proxy);
        }
        ensure!(next.len() < before, "unknown group member or group cycle");
        pending = next;
    }
    if !map.contains_key("GLOBAL") {
        let all = order.iter().map(|name| map[name].clone()).collect();
        map.insert("GLOBAL".into(), Arc::new(SelectorGroup::new("GLOBAL", all)));
    }
    let map = Arc::new(map);
    registry.publish(map.clone());
    validate_edges(&map)?;
    Ok(Graph {
        keys,
        map,
        registry,
        checks,
    })
}

#[cfg(test)]
mod reuse_tests {
    use super::*;
    use crate::{Engine, engine::Profile};
    use serde_json::json;
    use std::path::Path;

    #[tokio::test]
    async fn explicit_direct_keeps_h3_sessions_only_while_policy_matches() {
        let profile = |port: u16, via: &str, ipv6: bool| -> Profile {
            serde_json::from_value(json!({
                "ipv6":ipv6, "proxies":[
                    {"name":"front", "type":"socks5","server":"127.0.0.1","port":2020,"udp":true},
                    {"name":"test","type":"vless","server":"192.0.2.10","port":port,
                     "tls":true,"servername":"test.example","network":"xhttp","alpn":["h3"],
                     "uuid":"00112233-4455-6677-8899-aabbccddeeff","dialer-proxy":via,
                     "xhttp-opts":{"mode":"packet-up","path":"/test"}}],
                "rules":["MATCH,test"]}))
            .unwrap()
        };
        let (a, _) = Engine::load(&mut profile(443, "DIRECT", false), Path::new("."), true)
            .await
            .unwrap();
        a.map["test"].health().record_delay(42);
        for (port, via, ipv6, reuse) in [
            (443, "DIRECT", false, true),
            (8443, "DIRECT", false, false),
            (443, "DIRECT", true, false),
            (443, "front", false, false),
        ] {
            let (b, _) = Engine::stage(
                &mut profile(port, via, ipv6),
                Path::new("."),
                true,
                Some(&a),
                None,
            )
            .await
            .unwrap();
            assert_eq!(Arc::ptr_eq(&a.map["test"], &b.map["test"]), reuse);
            assert_eq!(b.shares_default_ech(&a), reuse);
            if reuse {
                assert_eq!(b.map["test"].last_delay(), 42);
            }
            if via == "front" {
                let (c, _) = Engine::stage(
                    &mut profile(port, via, ipv6),
                    Path::new("."),
                    true,
                    Some(&b),
                    None,
                )
                .await
                .unwrap();
                assert!(!Arc::ptr_eq(&c.map["test"], &b.map["test"]));
                assert!(Arc::ptr_eq(
                    &c.map["test"].dialer_front().unwrap(),
                    &c.map["front"]
                ));
            }
        }
    }
}
