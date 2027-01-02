use crate::{
    dns, geo, outbound, proxies,
    rules::{Decision, Query, Rules},
    tun,
};
use anyhow::{Context, Result, bail, ensure};
use meow_common::{ConnType, Metadata, Network, Proxy, is_valid_host, metadata_ip_literal};
use meow_dns::{Resolver, ResolverHostHook};
use serde::Deserialize;
use serde_json::Value;
use smol_str::SmolStr;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcessMode {
    #[default]
    Strict,
    Always,
    Off,
}

// Missing fields use Profile::default. serde-saphyr treats a null sequence
// as empty, so handle null before decoding a list that controls access.
fn non_null<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<T, D::Error> {
    Option::<T>::deserialize(input)?
        .ok_or_else(|| serde::de::Error::custom("expected an access-control list"))
}

fn credentials<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Arc<[String]>, D::Error> {
    non_null::<_, Vec<String>>(input).map(Into::into)
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
pub struct Profile {
    pub port: u16,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub(crate) ss_config: Option<String>,
    #[serde(skip)]
    pub(crate) ss_public: Option<String>,
    pub(crate) vmess_config: Option<String>,
    #[serde(skip)]
    pub(crate) vmess_public: Option<String>,
    pub(crate) tuic_server: crate::listeners::tuic::Config,
    pub inbound_tfo: bool,
    // Darwin's mihomo reports the requested value and falls back to
    // ordinary TCP for both IPv4 and IPv6 listeners.
    pub inbound_mptcp: Option<bool>,
    pub(crate) sniffer: crate::sniff::Config,
    #[serde(skip)]
    pub(crate) sniffing: Option<bool>,
    pub geodata_mode: bool,
    pub geodata_loader: geo::Loader,
    pub geosite_matcher: geo::Matcher,
    #[serde(flatten)]
    pub(crate) geo_update: geo::update::Config,
    pub allow_lan: bool,
    pub bind_address: Option<String>,
    pub interface_name: Option<String>,
    #[serde(deserialize_with = "credentials")]
    pub authentication: Arc<[String]>,
    pub find_process_mode: ProcessMode,
    pub lan_allowed_ips: Option<Vec<ipnet::IpNet>>,
    #[serde(deserialize_with = "non_null")]
    pub lan_disallowed_ips: Option<Vec<ipnet::IpNet>>,
    #[serde(deserialize_with = "non_null")]
    pub skip_auth_prefixes: Option<Vec<ipnet::IpNet>>,
    pub(crate) external_controller_cors: Option<crate::control::CorsConfig>,
    pub(crate) cors_allow_origins: Option<crate::control::Origins>,
    pub external_controller: Option<String>,
    pub external_controller_unix: Option<PathBuf>,
    pub external_controller_pipe: Option<PathBuf>,
    pub secret: String,
    pub mode: Option<String>,
    pub ipv6: Option<bool>,
    pub dns: dns::Dns,
    pub(crate) hosts: dns::Hosts,
    #[serde(default = "tun::omitted", deserialize_with = "tun::from_profile")]
    pub tun: tun::Config,
    pub proxies: Vec<Value>,
    pub proxy_groups: Vec<proxies::Group>,
    pub rules: Vec<String>,
    #[serde(skip)]
    pub(crate) rule_state: Option<crate::rules::RuleState>,
    pub(crate) proxy_providers: Option<Value>,
    pub(crate) rule_providers: Option<Value>,
    pub listeners: Vec<crate::listeners::Spec>,
    pub sub_rules: std::collections::HashMap<String, Vec<String>>,
    pub(crate) global_client_fingerprint: Option<String>,
    pub(crate) global_ua: Option<String>,
    pub(crate) etag_support: Option<bool>,
    pub(crate) keep_alive_idle: Option<u64>,
    pub(crate) keep_alive_interval: Option<u64>,
    pub(crate) disable_keep_alive: Option<bool>,
    pub unified_delay: bool,
    pub log_level: Option<String>,
    pub profile: Persistence,
    pub tcp_concurrent: bool,
}
impl Profile {
    fn keepalive(&self) -> Result<Option<meow_common::OutboundTcpKeepalive>> {
        use meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS;
        if self.keep_alive_idle.is_none()
            && self.keep_alive_interval.is_none()
            && self.disable_keep_alive.is_none()
        {
            return Ok(None);
        }
        let mut tcp = meow_common::OutboundTcpKeepalive {
            enabled: !self.disable_keep_alive.unwrap_or(false),
            ..Default::default()
        };
        for (field, value) in [
            (&mut tcp.idle, self.keep_alive_idle),
            (&mut tcp.interval, self.keep_alive_interval),
        ] {
            if let Some(seconds) = value.filter(|v| *v > 0) {
                ensure!(
                    seconds <= MAX_TCP_KEEPALIVE_SECS,
                    "invalid TCP keep-alive time"
                );
                *field = std::time::Duration::from_secs(seconds);
            }
        }
        Ok(Some(tcp))
    }
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Persistence {
    pub store_selected: Option<bool>,
    pub store_fake_ip: bool,
}

pub struct Engine {
    pub policy: meow_common::DirectPolicyCell,
    pub map: Arc<proxies::Map>,
    _registry: meow_proxy::dialer::ProxyRegistry,
    pub rules: Rules,
    // Outbound dials still need a bootstrap resolver when controller DNS
    // is disabled. Keep the switch in the same generation as the resolver.
    pub(crate) dns_enabled: bool,
    pub resolver: Arc<Resolver>,
    pub(crate) country: Option<geo::Country>,
    pub(crate) geo_update: geo::update::Plan,
    pub mode: AtomicU8,
    pub(crate) sniffing: AtomicBool,
    pub(crate) sniffer: Option<Box<crate::sniff::Policy>>,
    process_mode: ProcessMode,
    pub(crate) cors: crate::control::Cors,
    pub up: Arc<AtomicU64>,
    pub down: Arc<AtomicU64>,

    pub connections: Arc<crate::flows::Table>,
    pub providers: crate::providers::Catalog,
    pub keys: std::collections::HashMap<SmolStr, [u8; 32]>,
    pub guards: std::sync::OnceLock<Vec<meow_common::LocalTcpListenerGuard>>,
    slot: meow_dns::ResolverSlot,
    bootstrap: Arc<Resolver>,
    ech: Arc<outbound::EchDns>,
    dns_key: [u8; 32],
    peer_key: Option<[u8; 32]>,
    dns_sites: Option<geo::FileIdentity>,
    dns_policy_key: Option<[u8; 32]>,
    site_cache: Option<Box<crate::rules::SiteCache>>,
    separate: bool,
    unified: bool,
    pub(crate) keepalive: Option<meow_common::OutboundTcpKeepalive>,
    pub ports: Vec<u16>,
    pub listeners: crate::listeners::Bindings,
    pub(crate) tuic: Option<Arc<crate::tuic_server::Binding>>,
    pub dns_limit: Arc<tokio::sync::Semaphore>,
}
impl Engine {
    pub(crate) fn network_changed(&self) {
        self.ech.network_changed();
        meow_common::reset_sessions_reachable(self.map.values().cloned());
    }

    #[cfg(test)]
    pub async fn load(
        p: &mut Profile,
        root: &Path,
        offline: bool,
    ) -> Result<(Arc<Self>, Vec<proxies::Check>)> {
        Self::stage(p, root, offline, None, None).await
    }
    // Follow manual selectors only. Never pick a balancing or failover
    // member, or record a proxy use, just to prepare a DNS lookup.
    pub(crate) fn default_leaf(&self) -> Option<&Arc<dyn Proxy>> {
        let target = match self.mode.load(Ordering::Relaxed) {
            0 => self.rules.default_target()?,
            1 => "GLOBAL",
            _ => return None,
        };
        let mut proxy = self.map.get(target)?;
        for _ in 0..64 {
            if proxy.adapter_type() != meow_common::AdapterType::Selector {
                return Some(proxy);
            }
            proxy = self.map.get(proxy.current()?.as_str())?;
        }
        None
    }

    pub(crate) fn shares_default_ech(&self, old: &Engine) -> bool {
        Arc::ptr_eq(&self.ech, &old.ech)
            && self
                .default_leaf()
                .zip(old.default_leaf())
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    }

    pub(crate) fn prepare_changed_default(
        &self,
        previous: Option<&Arc<dyn Proxy>>,
    ) -> Option<futures::future::BoxFuture<'static, ()>> {
        let leaf = self.default_leaf()?;
        if previous.is_some_and(|p| Arc::ptr_eq(p, leaf)) {
            return None;
        }
        leaf.prepare_ech()
    }

    pub(crate) fn startup_ech(&self) -> Option<futures::future::BoxFuture<'static, ()>> {
        if !self.ech.independent_bootstrap {
            return None;
        }
        self.prepare_changed_default(None)
    }

    pub fn publish(&self) {
        meow_common::set_host_resolver(Arc::new(ResolverHostHook::new_with_proxy_resolver(
            self.resolver.clone(),
            self.separate.then(|| self.bootstrap.clone()),
        )));
        meow_proxy::health::set_unified_delay(self.unified);
        meow_common::set_outbound_tcp_keepalive(self.keepalive.unwrap_or_default());
    }
    pub async fn stage(
        p: &mut Profile,
        root: &Path,
        offline: bool,
        old: Option<&Self>,
        force: Option<(&str, &str)>,
    ) -> Result<(Arc<Self>, Vec<proxies::Check>)> {
        let cors = crate::control::Cors::compile(
            p.external_controller_cors.as_ref(),
            p.cors_allow_origins.as_ref(),
        )?;
        let keepalive = p.keepalive()?;
        let sniffer = p.sniffer.compile()?;
        p.global_ua = p
            .global_ua
            .take()
            .map(|s| s.trim().to_owned())
            .filter(|v| !v.is_empty());
        p.dns.configure_hosts(&p.hosts)?;
        let mut sites =
            crate::rules::SiteIndex::configured(root, p.geodata_loader, p.geosite_matcher)
                .reuse(old.and_then(|engine| engine.site_cache.as_deref()));
        let (providers, rules) =
            crate::providers::load_for(p, root, offline, force, old, &mut sites).await?;
        let mode = match p
            .mode
            .as_deref()
            .unwrap_or("rule")
            .to_ascii_lowercase()
            .as_str()
        {
            "rule" => 0,
            "global" => 1,
            "direct" => 2,
            _ => bail!("invalid mode"),
        };
        ensure!(
            p.authentication.iter().all(|a| a
                .split_once(':')
                .is_some_and(|(u, p)| !u.is_empty() && !p.is_empty())),
            "bad authentication entry"
        );
        let country = {
            let mut codes = std::collections::BTreeSet::new();
            rules.geoip_codes(&mut codes);
            for block in providers.sub_rules.values() {
                block.geoip_codes(&mut codes);
            }
            if let Some(code) = p.dns.geoip_code() {
                codes.insert(code);
            }
            geo::country(root, p.geodata_mode, p.geodata_loader, codes)?
        };
        drop(std::mem::take(&mut p.rules));
        drop(std::mem::take(&mut p.sub_rules));
        p.dns.ipv6.get_or_insert(p.ipv6.unwrap_or(false));
        use sha2::Digest;
        // Both reuse paths must agree on the egress. Toggling TUN may
        // change physical-interface binding without changing a DNS field.
        // Inactive device preferences cannot affect an existing socket.
        let egress = (
            offline,
            &p.interface_name,
            p.tun.enable.then_some((p.tun.auto_route, &p.tun.device)),
        );
        let listen = p.dns.listen.take();
        let dns_key: [u8; 32] =
            sha2::Sha256::digest(serde_json::to_vec(&(&p.dns, egress, &p.hosts))?).into();
        p.dns.listen = listen;
        let matching = old.filter(|e| e.dns_key == dns_key);
        // A change to ordinary DNS must invalidate ordinary answers. A
        // separate, unproxied numeric DoH pool can still finish its ECH
        // lookup and keep verified direct H3 sessions at their original TTL.
        let peer_key = if p.dns.enable && !p.dns.proxy_server_nameserver.is_empty() {
            Some(
                sha2::Sha256::digest(serde_json::to_vec(&(
                    p.dns.peer_settings(),
                    egress,
                    &p.hosts,
                ))?)
                .into(),
            )
        } else {
            None
        };
        let same_peer = old.filter(|e| {
            e.ech.independent_bootstrap && peer_key.is_some() && e.peer_key == peer_key
        });
        let (bootstrap, ech) = if let Some(e) = matching.or(same_peer) {
            e.ech.retire_unused();
            (e.bootstrap.clone(), e.ech.clone())
        } else {
            let bootstrap = p.dns.bootstrap(offline).await?;
            let ech = outbound::EchDns::for_engine(
                bootstrap.clone(),
                &p.dns.proxy_server_nameserver,
                p.dns.enable && !p.dns.proxy_server_nameserver.is_empty(),
            )?;
            (bootstrap, ech)
        };
        let slot = meow_dns::new_resolver_slot(bootstrap.clone());
        let policy = meow_common::DirectPolicyCell::default();
        let graph = proxies::build(
            std::mem::take(&mut p.proxies),
            std::mem::take(&mut p.proxy_groups),
            p.global_client_fingerprint.as_deref(),
            &ech,
            slot.clone(),
            policy.clone(),
            matching
                .map(proxies::Reuse::All)
                .or_else(|| same_peer.map(proxies::Reuse::DirectH3)),
        )?;
        for action in rules
            .targets()
            .chain(providers.sub_rules.values().flat_map(|r| r.targets()))
        {
            ensure!(graph.map.contains_key(action), "unknown rule target")
        }
        let listeners =
            crate::listeners::compile_at(p, &graph.map, old.map(|e| &e.listeners), root)?;
        let tuic =
            crate::tuic_server::Binding::compile(p, root, old.and_then(|e| e.tuic.as_ref()))?;
        let router = p.dns.router(offline).await?;
        let dns_sites = if p.dns.has_geosite_policy() {
            Some(sites.identity().map_err(anyhow::Error::msg)?)
        } else {
            None
        };
        let resolver = if p.dns.enable {
            p.dns
                .resolver(
                    root,
                    &mut sites,
                    country.clone(),
                    &graph.map,
                    offline,
                    old.map(|e| e.resolver.as_ref()),
                    matching.is_some_and(|prior| {
                        prior.dns_sites == dns_sites
                            && prior.dns_policy_key == p.dns.policy_key
                            && (p.dns.geoip_code().is_none()
                                || prior.country.as_ref().map(|db| db.identity())
                                    == country.as_ref().map(|db| db.identity()))
                    }),
                    p.profile.store_fake_ip,
                    router.as_ref(),
                )
                .await?
        } else {
            bootstrap.clone()
        };
        // The compiled routing and DNS predicates now own exactly the
        // provider handles they use, including DNS-only providers.
        drop(std::mem::take(&mut p.dns.sets));
        slot.write().resolver = resolver.clone();
        let separate = p.dns.enable && !p.dns.proxy_server_nameserver.is_empty();
        let connections = old.map(|e| e.connections.clone()).unwrap_or_default();
        let site_cache = sites.into_cache();
        let geo_update = p.geo_update.plan(
            p.geodata_mode,
            country.as_ref().is_some_and(|db| db.identity().is_some()),
            site_cache.is_some(),
        )?;
        let engine = Self {
            policy,
            map: graph.map,
            _registry: graph.registry,
            rules,
            dns_enabled: p.dns.enable,
            resolver,
            country,
            geo_update,
            mode: mode.into(),
            sniffing: (sniffer.is_some() && p.sniffing.unwrap_or(true)).into(),
            sniffer,
            process_mode: p.find_process_mode,
            cors,
            up: connections.up.clone(),
            down: connections.down.clone(),
            connections,

            slot,
            ech,
            bootstrap,
            dns_key,
            peer_key,
            dns_sites,
            dns_policy_key: p.dns.policy_key,
            site_cache,
            separate,
            unified: p.unified_delay,
            keepalive,
            providers,
            keys: graph.keys,
            guards: Default::default(),
            ports: listeners.keys().map(SocketAddr::port).collect(),
            listeners,
            tuic,
            dns_limit: Arc::new(tokio::sync::Semaphore::new(1024)),
        };
        let engine = Arc::new(engine);
        if let Some(router) = router {
            ensure!(
                router.engine.set(Arc::downgrade(&engine)).is_ok(),
                "DNS router already bound"
            );
        }
        Ok((engine, graph.checks))
    }
    pub(crate) fn decide_route<'a>(
        &self,
        rules: &'a Rules,
        q: &Query<'_>,
        pinned: bool,
    ) -> (Decision<'a>, Option<(&'a str, &'a str)>) {
        let geo = |ip, code: &str| {
            self.country
                .as_ref()
                .is_some_and(|db| geo::matches(db, ip, code))
        };
        if !q.udp || pinned {
            return rules.decide_traced(q, geo);
        }
        rules.decide_eligible(q, geo, |target| {
            // Skipping is solely a rule-mode capability decision. Unknown,
            // denied or pinned targets must stop the scan and fail closed.
            self.map
                .get(target)
                .is_none_or(|p| p.support_udp() || udp_pinned(p.as_ref()))
        })
    }

    pub async fn route(
        &self,
        src: SocketAddr,
        host: &str,
        port: u16,
        kind: ConnType,
        udp: bool,
        ingress: Option<&crate::listeners::Ingress>,
    ) -> Result<(&dyn Proxy, Metadata, (&str, &str))> {
        self.route_with_hint(src, host, port, kind, udp, ingress, None)
            .await
    }

    pub(crate) fn inspect_tcp(
        &self,
        src: SocketAddr,
        host: &str,
        port: u16,
    ) -> Option<crate::sniff::Inspect> {
        let policy = self.sniffer.as_deref()?;
        if !self.sniffing.load(Ordering::Relaxed) || port == 0 || !is_valid_host(host) {
            return None;
        }
        let ip = metadata_ip_literal(host).map(|ip| ip.to_canonical());
        let Some(dst) = ip else {
            return policy.eligible(src.ip().to_canonical(), None, host, false, port);
        };
        let fake = self.resolver.in_fake_ip_range(dst);
        let mapped = !fake && self.resolver.mode() == meow_common::DnsMode::Mapping;
        let domain = if fake || mapped {
            self.resolver.reverse_lookup(dst)
        } else {
            None
        };
        if fake && domain.is_none() {
            return None;
        }
        policy.eligible(
            src.ip().to_canonical(),
            Some(dst),
            domain.as_deref().unwrap_or(""),
            mapped && domain.is_some(),
            port,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn route_with_hint(
        &self,
        src: SocketAddr,
        host: &str,
        port: u16,
        kind: ConnType,
        udp: bool,
        ingress: Option<&crate::listeners::Ingress>,
        hint: Option<&crate::sniff::Hint>,
    ) -> Result<(&dyn Proxy, Metadata, (&str, &str))> {
        ensure!(port > 0 && is_valid_host(host), "invalid destination");
        let mut dst = metadata_ip_literal(host).map(|ip| ip.to_canonical());
        let mut domain = match dst {
            Some(ip) if self.resolver.in_fake_ip_range(ip) => {
                dst = None;
                self.resolver
                    .reverse_lookup(ip)
                    .context("unmapped fake IP")?
            }
            Some(ip) => {
                ensure!(
                    !ip.is_unspecified() && !(ip.is_loopback() && self.ports.contains(&port)),
                    "invalid or recursive destination"
                );
                if self.resolver.mode() == meow_common::DnsMode::Mapping {
                    self.resolver.reverse_lookup(ip).unwrap_or_default()
                } else {
                    SmolStr::default()
                }
            }
            None => Metadata::lower_host(host.trim_end_matches('.')),
        };
        ensure!(
            !(domain.eq_ignore_ascii_case("localhost") && self.ports.contains(&port)),
            "recursive destination"
        );
        // Always validate the original destination first. A routing-only
        // hint cannot change DNS resolution or the outbound address.
        if let Some(hint) = hint.filter(|h| h.override_destination) {
            ensure!(
                is_valid_host(&hint.host)
                    && metadata_ip_literal(&hint.host).is_none()
                    && !(hint.host.eq_ignore_ascii_case("localhost") && self.ports.contains(&port)),
                "invalid inspected destination"
            );
            dst = None;
            domain = hint.host.clone();
        }
        let network = if udp { Network::Udp } else { Network::Tcp };
        let mut ips = vec![];
        let mut resolved = false;
        let source = src.ip().to_canonical();
        let mut process: Option<meow_common::ProcessInfo> = match self.process_mode {
            ProcessMode::Strict => None,
            ProcessMode::Off => Some(Default::default()),
            ProcessMode::Always => Some(
                meow_common::find_process_async(network, src)
                    .await
                    .unwrap_or_default(),
            ),
        };
        let mut trace = ("", "");
        // A long-lived SOCKS association may outlive a reload. A new UDP
        // destination must not inherit a different listener's privileges.
        let listener = ingress
            .map(|v| {
                if kind == ConnType::Tuic {
                    // TCP may share a port with TUIC. A stale QUIC session
                    // cannot route under another binding after rotation.
                    return self
                        .tuic
                        .as_ref()
                        .filter(|b| b.addr() == v.address && Arc::ptr_eq(&b.listener, &v.accepted))
                        .map(|b| &b.listener)
                        .context("TUIC listener retired");
                }
                self.listeners
                    .get(&v.address)
                    .filter(|current| Arc::ptr_eq(current, &v.accepted) || **current == v.accepted)
                    .context("listener retired or policy changed")
            })
            .transpose()?;
        if udp && listener.is_some_and(|l| !l.udp) {
            bail!("listener UDP disabled");
        }
        let inbound_name = listener.map_or("", |l| l.name.as_str());
        let inbound_port = ingress.map_or(0, |v| v.address.port());
        let inbound_user = ingress.and_then(|v| v.user.as_deref());
        let special = listener.and_then(|l| l.route.as_ref());
        let rules = special
            .and_then(|v| v.rule.as_deref())
            .and_then(|k| self.providers.sub_rules.get(k))
            .map(Arc::as_ref)
            .unwrap_or(&self.rules);
        let target = if let Some(tag) = special.and_then(|v| v.proxy.as_deref()) {
            trace = ("Listener", inbound_name);
            tag
        } else {
            match self.mode.load(Ordering::Relaxed) {
                1 => "GLOBAL",
                2 => "DIRECT",
                _ => loop {
                    let q = Query {
                        host: hint.map_or(domain.as_str(), |h| h.host.as_str()),
                        ips: if resolved { &ips } else { dst.as_slice() },
                        resolved,
                        port,
                        udp,
                        process: process.as_ref().map(|p| p.name.as_str()),
                        process_path: process.as_ref().map_or("", |p| p.path.as_str()),
                        uid: process.as_ref().and_then(|p| p.uid),
                        inbound: Some(kind),
                        inbound_name,
                        inbound_port,
                        inbound_user: inbound_user.unwrap_or_default(),
                        src_ips: if source.is_unspecified() {
                            &[]
                        } else {
                            std::slice::from_ref(&source)
                        },
                        src_port: if source.is_unspecified() {
                            0
                        } else {
                            src.port()
                        },
                    };
                    let (decision, matched) = self.decide_route(rules, &q, special.is_some());
                    match decision {
                        Decision::Route(target) => {
                            trace = matched.unwrap_or_default();
                            break target;
                        }
                        Decision::Miss => break "DIRECT",
                        Decision::PatternLimit => bail!("rule pattern execution limit reached"),
                        Decision::Resolve => {
                            ensure!(!resolved, "duplicate DNS request");
                            // Resolution here is a routing hint. A downstream proxy
                            // may still be able to resolve the name independently.
                            ips = self
                                .resolver
                                .resolve_ips(&domain)
                                .await
                                .ok()
                                .flatten()
                                .unwrap_or_default();
                            resolved = true;
                        }
                        Decision::Process => {
                            ensure!(process.is_none(), "duplicate process lookup");
                            process = Some(
                                meow_common::find_process_async(network, src)
                                    .await
                                    .unwrap_or_default(),
                            );
                        }
                    }
                },
            }
        };
        let proxy = self.map.get(target).context("route missing")?;
        ensure!(
            target != "REJECT" && target != "REJECT-DROP",
            "rejected by rule"
        );
        ensure!(!udp || proxy.support_udp(), "UDP unsupported");
        let meta = Metadata {
            src_ip: Some(src.ip()),
            src_port: src.port(),
            network,
            conn_type: kind,
            in_name: inbound_name.into(),
            in_port: inbound_port,
            // Use UUIDs for IN-USER routing only. Keep them out of the
            // outbound metadata and /connections just as in /rules.
            in_user: inbound_user
                .filter(|user| kind != ConnType::Tuic && !crate::listeners::private_user(user))
                .map(SmolStr::new),
            special_route: special.cloned(),
            dst_ip: dst,
            dst_port: port,
            host: domain,
            sniff_host: hint.map(|h| h.host.clone()).unwrap_or_default(),
            dns_mode: self.resolver.mode(),
            process: process.as_ref().map_or("", |p| p.name.as_str()).into(),
            process_path: process.as_ref().map_or("", |p| p.path.as_str()).into(),
            uid: process.as_ref().and_then(|p| p.uid),
            local_origin: src.ip().is_loopback() || kind == ConnType::Tun,
            ..Default::default()
        };
        self.providers.touch(target);
        Ok((proxy.as_ref(), meta, trace))
    }
}

/// Inspect a UDP-incapable group without advancing load-balancing state.
/// A TCP peek works even when the group itself disables UDP. Do not let a
/// matched relay, a named front hop or a reject choice fall through to DIRECT.
fn udp_pinned(proxy: &dyn Proxy) -> bool {
    use meow_common::AdapterType::*;
    use std::collections::HashSet;
    fn visit(proxy: &dyn Proxy, peek: &Metadata, seen: &mut HashSet<*const ()>, depth: u8) -> bool {
        if depth == 0 {
            return true;
        }
        match proxy.adapter_type() {
            Relay | Reject | RejectDrop => true,
            Selector | Fallback | UrlTest => proxy
                .unwrap_proxy(peek, false)
                .is_none_or(|member| visit(member.as_ref(), peek, seen, depth - 1)),
            // The graph is acyclic. Only a load balancer branches, so visit
            // shared subgraphs once without limiting the number of members.
            LoadBalance => {
                seen.insert(std::ptr::from_ref(proxy).cast())
                    && proxy.member_proxies().is_none_or(|members| {
                        members.is_empty()
                            || members
                                .iter()
                                .any(|p| visit(p.as_ref(), peek, seen, depth - 1))
                    })
            }
            _ => proxy.has_configured_dialer(),
        }
    }
    visit(proxy, &Metadata::default(), &mut HashSet::new(), 64)
}

// Tagged DNS may select a group containing DIRECT. Break the strong
// slot -> resolver -> group -> DIRECT -> slot cycle on retirement.
impl Drop for Engine {
    fn drop(&mut self) {
        self.slot.write().resolver = self.bootstrap.clone();
    }
}

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    #[tokio::test]
    async fn private_accounts_match_before_metadata_is_redacted() {
        let id = "12345678-1234-4321-8765-000000000001";
        let mut p: Profile = serde_json::from_value(serde_json::json!({
            "mixed-port": 8123, "find-process-mode": "off",
            "authentication": [format!("{id}:secret"),"Alice:other"],
            "rules":[format!("IN-USER,{id},DIRECT"),"IN-USER,Alice,DIRECT","MATCH,REJECT"],
        }))
        .unwrap();
        let (engine, _) = Engine::load(&mut p, Path::new("."), true).await.unwrap();
        let address: SocketAddr = "127.0.0.1:8123".parse().unwrap();
        let source = "127.0.0.1:12000".parse().unwrap();
        for (user, shown, trace) in [(id, None, "<redacted>"), ("Alice", Some("Alice"), "Alice")] {
            let ingress = crate::listeners::Ingress {
                address,
                local_ip: address.ip(),
                user: Some(user.into()),
                accepted: engine.listeners[&address].clone(),
            };
            let (_, meta, rule) = engine
                .route(
                    source,
                    "192.0.2.5",
                    443,
                    ConnType::Socks5,
                    false,
                    Some(&ingress),
                )
                .await
                .unwrap();
            assert_eq!(meta.in_user.as_deref(), shown);
            assert_eq!(rule, ("InUser", trace));
        }
    }

    #[tokio::test]
    async fn tun_routing_hint_can_select_rules_without_replacing_the_original_ip() {
        let mut p: Profile = serde_json::from_value(serde_json::json!({
            "sniffer":{"enable":true, "sniff":{"HTTP":{"ports":[8080]}}},
            "rules":["DOMAIN,match.example,DIRECT", "MATCH,REJECT"],
        }))
        .unwrap();
        let (e, _) = Engine::load(&mut p, Path::new("."), true).await.unwrap();
        let source = "127.0.0.1:12000".parse().unwrap();
        let dst = "192.0.2.5";
        assert!(e.inspect_tcp(source, dst, 8080).is_some());
        assert!(e.inspect_tcp(source, "known.example", 8080).is_none());
        assert!(e.inspect_tcp(source, dst, 443).is_none());
        assert!(
            e.route(source, dst, 8080, ConnType::Tun, false, None)
                .await
                .is_err()
        );
        for replace in [false, true] {
            let hint = crate::sniff::Hint {
                host: "match.example".into(),
                override_destination: replace,
            };
            let (outbound, meta, _) = e
                .route_with_hint(source, dst, 8080, ConnType::Tun, false, None, Some(&hint))
                .await
                .unwrap();
            assert_eq!(outbound.name(), "DIRECT");
            assert_eq!(meta.sniff_host, "match.example");
            assert_eq!(meta.host, if replace { "match.example" } else { "" });
            assert_eq!(meta.dst_ip, (!replace).then(|| dst.parse().unwrap()));
        }
        e.sniffing.store(false, Ordering::Relaxed);
        assert!(e.inspect_tcp(source, dst, 8080).is_none());
    }

    #[tokio::test]
    async fn udp_only_slides_past_plain_incapable_rule_targets() {
        let mut p: Profile = serde_json::from_value(serde_json::json!({
            "proxies": [
                {"name":"tcp","type":"socks5","server":"127.0.0.1","port":21201,"udp":false},
                {"name":"chain","type":"socks5","server":"127.0.0.1","port":21202,
                    "udp":false,"dialer-proxy":"tcp"}
            ],
            "proxy-groups": [
                {"name":"multi","type":"relay","proxies":["tcp","chain"]},
                {"name":"blocked","type":"select","disable-udp":true,"proxies":["REJECT"]},
                {"name":"choice","type":"select","proxies":["tcp","multi","chain","blocked","DIRECT"]}
            ],
            "listeners":[
                {"name":"fixed","type":"mixed","port":21203,"proxy":"tcp"},
                {"name":"policy","type":"socks","port":21204,"rule":"only"},
                {"name":"no_udp","type":"socks","port":21205,"udp":false}
            ],
            "sub-rules":{"only":["MATCH,tcp","MATCH,DIRECT"]},
            "rules":["NETWORK,UDP,choice","MATCH,DIRECT"]
        })).unwrap();
        let (e, _) = Engine::load(&mut p, Path::new("."), true).await.unwrap();
        let source = "127.0.0.1:12000".parse().unwrap();
        let route = || e.route(source, "example.test", 443, ConnType::Tun, true, None);
        let (proxy, _, trace) = route().await.unwrap();
        assert_eq!((proxy.name(), trace), ("DIRECT", ("Match", "")));
        for (&address, listener) in &e.listeners {
            let ingress = crate::listeners::Ingress {
                address,
                local_ip: address.ip(),
                accepted: listener.clone(),
                user: None,
            };
            assert!(
                e.route(
                    source,
                    "example.test",
                    443,
                    ConnType::Socks5,
                    true,
                    Some(&ingress)
                )
                .await
                .is_err()
            );
        }
        let choice = e.map["choice"].selection().unwrap();
        for name in ["multi", "chain", "blocked"] {
            choice.set(name).await.unwrap();
            assert!(
                route().await.is_err(),
                "pinned {name} fell through to DIRECT"
            );
        }
        choice.set("DIRECT").await.unwrap();
        assert_eq!(route().await.unwrap().0.name(), "choice");
        e.map["GLOBAL"]
            .selection()
            .unwrap()
            .set("tcp")
            .await
            .unwrap();
        e.mode.store(1, Ordering::Relaxed);
        assert!(route().await.is_err());
    }

    #[tokio::test]
    async fn independent_h3_bootstrap_survives_only_unrelated_dns_changes() {
        use serde_json::json;
        let mut base = json!({
            "proxies": [{
                "name":"H3", "type":"vless", "server":"192.0.2.20", "port":443,
                "uuid":"00112233-4455-6677-8899-aabbccddeeff","tls":true,
                "servername":"private.example","network":"xhttp","alpn":["h3"],
                "ech-opts":{"enable":true,"query-server-name":"public.example"},
                "xhttp-opts":{"mode":"stream-up","path":"/t"}
            }, {"name":"other","type":"socks5","server":"127.0.0.1","port":1080}],
            "dns": {"enable":true,"nameserver":["127.0.0.1:5353"],
                    "proxy-server-nameserver":["https://127.0.0.1:9443/dns-query"]},
            "rules":["MATCH,H3"]
        });
        let mut unchecked = base["proxies"][0].clone();
        unchecked["name"] = json!("unchecked");
        unchecked["skip-cert-verify"] = json!(true);
        base["proxies"].as_array_mut().unwrap().push(unchecked);
        let mut profile: Profile = serde_json::from_value(base.clone()).unwrap();
        let (a, _) = Engine::load(&mut profile, Path::new("."), true)
            .await
            .unwrap();
        for (field, value, reuse) in [
            ("nameserver", json!(["127.0.0.1:5354"]), true),
            ("fake-ip-filter", json!(["test.example"]), true),
            (
                "proxy-server-nameserver",
                json!(["https://127.0.0.1:9444/dns-query"]),
                false,
            ),
            ("default-nameserver", json!(["127.0.0.1:5355"]), false),
            ("use-system-hosts", json!(false), false),
            ("use-hosts", json!(false), false),
            ("ipv6", json!(true), false),
            ("prefer-h3", json!(true), false),
        ] {
            let mut next = base.clone();
            next["dns"][field] = value;
            let mut profile: Profile = serde_json::from_value(next).unwrap();
            let (b, _) = Engine::stage(&mut profile, Path::new("."), true, Some(&a), None)
                .await
                .unwrap();
            assert_eq!(b.shares_default_ech(&a), reuse, "{field}");
            assert_eq!(Arc::ptr_eq(&a.bootstrap, &b.bootstrap), reuse, "{field}");
            assert!(!Arc::ptr_eq(&a.resolver, &b.resolver), "{field}");
            assert!(!Arc::ptr_eq(&a.map["other"], &b.map["other"]), "{field}");
            assert!(
                !Arc::ptr_eq(&a.map["unchecked"], &b.map["unchecked"]),
                "{field}"
            );
        }

        // Engine staging alone never opens a device. Test both reuse
        // branches by changing egress alone, then egress and application DNS.
        let mut previous = a;
        for tun in [
            json!({"enable":true}),
            json!({"enable":true, "auto-route":true}),
            json!({"enable":true, "auto-route":true, "device":"utun8"}),
            json!({"enable":false}),
        ] {
            let mut next = base.clone();
            next["tun"] = tun;
            let mut profile: Profile = serde_json::from_value(next.clone()).unwrap();
            let (current, _) =
                Engine::stage(&mut profile, Path::new("."), true, Some(&previous), None)
                    .await
                    .unwrap();
            assert!(!Arc::ptr_eq(&previous.bootstrap, &current.bootstrap));
            assert!(!Arc::ptr_eq(&previous.map["H3"], &current.map["H3"]));
            next["dns"]["nameserver"] = json!(["127.0.0.1:5354"]);
            let mut profile: Profile = serde_json::from_value(next).unwrap();
            let (edited, _) =
                Engine::stage(&mut profile, Path::new("."), true, Some(&previous), None)
                    .await
                    .unwrap();
            assert!(!Arc::ptr_eq(&previous.bootstrap, &edited.bootstrap));
            assert!(!Arc::ptr_eq(&previous.map["H3"], &edited.map["H3"]));
            previous = current;
        }
    }

    #[tokio::test]
    async fn ech_preparation_follows_only_a_changed_effective_selector() {
        let mut p: Profile = serde_json::from_value(serde_json::json!({
            "proxies": [{
                "name":"H3", "type":"vless", "server":"192.0.2.20", "port":443,
                "uuid":"00112233-4455-6677-8899-aabbccddeeff","tls":true,
                "servername":"private.example","network":"xhttp","alpn":["h3"],
                "ech-opts":{"enable":true,"query-server-name":"public.example"},
                "xhttp-opts":{"mode":"stream-up","path":"/t","host":"private.example"}
            }],
            "proxy-groups":[
                {"name":"nested","type":"select","proxies":["DIRECT","H3"]},
                {"name":"unrelated","type":"select","proxies":["DIRECT","H3"]},
                {"name":"automatic","type":"load-balance","proxies":["H3","DIRECT"],"interval":0},
                {"name":"route","type":"select","proxies":["nested","H3","automatic"]}
            ],
            "rules":["MATCH,route"]
        }))
        .unwrap();
        let (e, _) = Engine::load(&mut p, Path::new("."), true).await.unwrap();
        let start = e.default_leaf();
        assert!(e.prepare_changed_default(None).is_none());
        e.map["unrelated"]
            .selection()
            .unwrap()
            .set("H3")
            .await
            .unwrap();
        assert!(e.prepare_changed_default(start).is_none());
        e.map["nested"]
            .selection()
            .unwrap()
            .set("H3")
            .await
            .unwrap();
        // The returned DNS work is deliberately never polled in this test.
        assert!(e.prepare_changed_default(start).is_some());
        let h3 = e.default_leaf();
        e.map["route"].selection().unwrap().set("H3").await.unwrap();
        assert!(e.prepare_changed_default(h3).is_none());
        e.mode.store(2, Ordering::Relaxed);
        assert!(e.default_leaf().is_none());
        assert!(e.prepare_changed_default(h3).is_none());
        e.mode.store(0, Ordering::Relaxed);
        assert!(e.prepare_changed_default(None).is_some());
        e.map["route"]
            .selection()
            .unwrap()
            .set("automatic")
            .await
            .unwrap();
        assert!(e.prepare_changed_default(h3).is_none());
        assert_eq!(e.map["automatic"].usage_generation(), 0);
    }

    #[test]
    fn times_use_seconds_defaults_and_platform_limits() {
        assert!(Profile::default().keepalive().unwrap().is_none());
        let mut p = Profile {
            keep_alive_idle: Some(0),
            keep_alive_interval: Some(31),
            ..Default::default()
        };
        let policy = p.keepalive().unwrap().unwrap();
        assert_eq!(
            policy.idle,
            meow_common::OutboundTcpKeepalive::default().idle
        );
        assert_eq!(policy.interval.as_secs(), 31);
        p.keep_alive_idle = Some(32768);
        assert!(p.keepalive().is_err());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn keepalive_tunes_the_connected_socket() {
        use std::os::fd::AsRawFd;
        use tokio::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let read_opt = |level, key| {
            let mut result = 0i32;
            let mut size = std::mem::size_of_val(&result) as libc::socklen_t;
            // SAFETY: the descriptor is live and the output is a writable i32.
            let rc = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    level,
                    key,
                    (&raw mut result).cast(),
                    &mut size,
                )
            };
            assert_eq!(rc, 0);
            result
        };
        let mut p = Profile {
            keep_alive_idle: Some(90),
            keep_alive_interval: Some(31),
            ..Default::default()
        };
        p.keepalive().unwrap().unwrap().apply(&socket);
        assert_ne!(read_opt(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        assert_eq!(read_opt(libc::IPPROTO_TCP, libc::TCP_KEEPALIVE), 90);
        assert_eq!(read_opt(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 31);
        p.disable_keep_alive = Some(true);
        p.keepalive().unwrap().unwrap().apply(&socket);
        assert_eq!(read_opt(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    }
}
