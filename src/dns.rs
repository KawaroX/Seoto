mod filters;
#[cfg(test)]
mod flight_tests;
mod hosts;
mod routed;
use crate::{geo, proxies::Map};
use anyhow::{Context, Result, bail, ensure};
pub(crate) use hosts::Hosts;
use indexmap::IndexMap;
use meow_common::DnsMode;
use meow_dns::{
    FallbackFilter, NameServerEntry, NameserverPolicy, PolicyEntry, Pool, Resolver, Skipper,
    SkipperMode, SystemHosts,
};
use meow_trie::DomainTrie;
use serde::Deserialize;
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

#[derive(serde::Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct Dns {
    pub enable: bool,
    pub listen: Option<SocketAddr>,
    pub ipv6: Option<bool>,
    enhanced_mode: Option<String>,
    fake_ip_range: Option<ipnet::IpNet>,
    fake_ip_filter: Vec<String>,
    fake_ip_filter_mode: Option<String>,
    fake_ip_ttl: Option<u32>,
    default_nameserver: Vec<String>,
    nameserver: Vec<String>,
    direct_nameserver: Vec<String>,
    direct_nameserver_follow_policy: bool,
    pub proxy_server_nameserver: Vec<String>,
    nameserver_policy: IndexMap<String, Policy>,
    fallback: Vec<String>,
    fallback_filter: Filter,
    fallback_lazy_query: bool,
    #[serde(skip)]
    pub(crate) sets: crate::rules::Sets,
    #[serde(skip)]
    pub(crate) policy_key: Option<[u8; 32]>,
    use_hosts: Option<bool>,
    use_system_hosts: Option<bool>,
    #[serde(skip)]
    static_hosts: Arc<DomainTrie<meow_dns::HostEntry>>,
    respect_rules: bool,
    prefer_h3: bool,
}
#[derive(serde::Serialize, Deserialize)]
#[serde(untagged)]
enum Policy {
    Single(String),
    Many(Vec<String>),
}

#[derive(serde::Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Filter {
    geoip: Option<bool>,
    geoip_code: Option<String>,
    ipcidr: Vec<ipnet::IpNet>,
    domain: Vec<String>,
    geosite: Vec<String>,
}

fn entries(urls: &[String], map: &Map) -> Result<Vec<NameServerEntry>> {
    urls.iter()
        .map(|s| {
            // In Clash syntax a fragment naming a proxy on a DoH URL is a
            // routing instruction. Never reinterpret an unknown group as SNI.
            let mut ns = if let Some((url, tag)) = s.rsplit_once('#') {
                let mut ns = NameServerEntry::parse(url)?;
                for part in tag.split('&') {
                    if let Some(v) = part.strip_prefix("h3=") {
                        let meow_dns::NameServerUrl::Https { h3, .. } = &mut ns.url else {
                            bail!("h3 requires HTTPS");
                        };
                        *h3 = match v {
                            "false" => meow_dns::H3Policy::Off,
                            "true" => meow_dns::H3Policy::Force,
                            "prefer" => meow_dns::H3Policy::Prefer,
                            _ => bail!("invalid DNS h3 policy"),
                        };
                    } else {
                        ensure!(ns.proxy.is_none(), "two DNS proxy tags");
                        ns.proxy = Some(part.to_owned());
                    }
                }
                ns
            } else {
                NameServerEntry::parse(s)?
            };
            if let Some(tag) = &ns.proxy {
                ensure!(
                    tag != meow_dns::RESPECT_RULES_PROXY && map.contains_key(tag.as_str()),
                    "unknown DNS proxy tag"
                );
            } else if map.contains_key(meow_dns::RESPECT_RULES_PROXY)
                && !matches!(
                    ns.url,
                    meow_dns::NameServerUrl::System
                        | meow_dns::NameServerUrl::RCode { .. }
                        | meow_dns::NameServerUrl::Tailscale { .. }
                )
            {
                ns.proxy = Some(meow_dns::RESPECT_RULES_PROXY.to_owned());
            }
            Ok(ns)
        })
        .collect()
}
impl Dns {
    // The separate node resolver never consults normal answers, fake IPs,
    // fallback policies or rule providers. Include all inputs to pool() and
    // bootstrap() that can affect its transport or host lookup.
    pub(crate) fn peer_settings(&self) -> impl serde::Serialize + '_ {
        (
            self.enable,
            &self.proxy_server_nameserver,
            &self.default_nameserver,
            self.prefer_h3,
            self.use_hosts,
            self.use_system_hosts,
            self.ipv6,
        )
    }

    pub(crate) fn configure_hosts(&mut self, entries: &Hosts) -> Result<()> {
        if !entries.is_empty() || !self.static_hosts.is_empty() {
            self.static_hosts = hosts::compile(entries)?;
        }
        Ok(())
    }
    fn upstreams(&self, urls: &[String], map: &Map) -> Result<Vec<NameServerEntry>> {
        let mut servers = entries(urls, map)?;
        for (server, raw) in servers.iter_mut().zip(urls) {
            if server.proxy.as_deref() == Some(meow_dns::RESPECT_RULES_PROXY)
                && server.url.needs_bootstrap().is_some()
            {
                ensure!(
                    !self.default_nameserver.is_empty(),
                    "rule-routed DNS hostname requires default-nameserver"
                );
            }
            if self.prefer_h3
                && !raw
                    .split(['?', '#', '&'])
                    .skip(1)
                    .any(|part| part.starts_with("h3="))
                && let meow_dns::NameServerUrl::Https { h3, .. } = &mut server.url
            {
                *h3 = meow_dns::H3Policy::Prefer;
            }
        }
        Ok(servers)
    }
    pub(crate) async fn router(&self, offline: bool) -> Result<Option<Arc<routed::Router>>> {
        if !self.enable || !self.respect_rules {
            return Ok(None);
        }
        ensure!(
            !self.proxy_server_nameserver.is_empty(),
            "dns.respect-rules requires proxy-server-nameserver"
        );
        let default = if self.default_nameserver.is_empty() {
            None
        } else {
            let plain = entries(&self.default_nameserver, &Map::new())?;
            ensure!(
                plain.iter().all(|v| v.url.needs_bootstrap().is_none()),
                "default-nameserver needs an IP"
            );
            Some(Arc::new(
                self.pool(&self.default_nameserver, &Map::new(), offline)
                    .await?,
            ))
        };
        Ok(Some(Arc::new(routed::Router::new(default))))
    }
    pub fn geoip_code(&self) -> Option<&str> {
        self.needs_geoip()
            .then(|| self.fallback_filter.geoip_code.as_deref().unwrap_or("CN"))
    }

    fn needs_geoip(&self) -> bool {
        self.enable && !self.fallback.is_empty() && self.fallback_filter.geoip.unwrap_or(true)
    }
    /// Both route ownership and the address allocator must use the same pool.
    pub fn fake_pool(&self) -> Result<Option<ipnet::Ipv4Net>> {
        if self.mode()? != DnsMode::FakeIp {
            return Ok(None);
        }
        let ipnet::IpNet::V4(range) = self.fake_ip_range.unwrap_or("198.18.0.1/16".parse()?) else {
            bail!("fake-ip-range must be IPv4");
        };
        Ok(Some(range.trunc()))
    }
    pub fn mode(&self) -> Result<DnsMode> {
        if !self.enable {
            return Ok(DnsMode::Normal);
        }
        match self.enhanced_mode.as_deref().unwrap_or("normal") {
            "normal" => Ok(DnsMode::Normal),
            "redir-host" => Ok(DnsMode::Mapping),
            "fake-ip" => Ok(DnsMode::FakeIp),
            _ => bail!("unsupported DNS mode"),
        }
    }
    async fn pool(&self, urls: &[String], map: &Map, offline: bool) -> Result<Resolver> {
        ensure!(!urls.is_empty(), "empty DNS pool");
        Ok(Resolver::new_with_bootstrap_with_proxies(
            self.upstreams(urls, map)?,
            vec![],
            entries(&self.default_nameserver, &Map::new())?,
            DnsMode::Normal,
            self.static_hosts.clone(),
            self.use_hosts != Some(false),
            self.ipv6.unwrap_or(false),
            None,
            None,
            map,
            offline,
        )
        .await?)
    }
    pub async fn bootstrap(&self, offline: bool) -> Result<Arc<Resolver>> {
        let mut r = if self.enable && !self.proxy_server_nameserver.is_empty() {
            self.pool(&self.proxy_server_nameserver, &Map::new(), offline)
                .await?
        } else {
            Resolver::new_system(
                self.static_hosts.clone(),
                self.use_hosts != Some(false),
                self.ipv6.unwrap_or(false),
            )
        };
        if self.use_hosts != Some(false) && self.use_system_hosts != Some(false) {
            r.set_system_hosts(Some(Arc::new(SystemHosts::new())))
        }
        Ok(Arc::new(r))
    }
    pub async fn resolver(
        &self,
        root: &Path,
        sites: &mut crate::rules::SiteIndex<'_>,
        geo: Option<geo::Country>,
        map: &Map,
        offline: bool,
        previous: Option<&Resolver>,
        equivalent: bool,
        persistent: bool,
        router: Option<&Arc<routed::Router>>,
    ) -> Result<Arc<Resolver>> {
        ensure!(
            !map.contains_key(meow_dns::RESPECT_RULES_PROXY),
            "reserved DNS group name"
        );
        let registry = router.map(|router| {
            let mut registry = map.clone();
            registry.insert(meow_dns::RESPECT_RULES_PROXY.into(), router.clone());
            registry
        });
        let routed = registry.as_ref().unwrap_or(map);
        let mut policy = NameserverPolicy::new().with_exclusive(true);
        for (key, upstreams) in &self.nameserver_policy {
            let urls = match upstreams {
                Policy::Single(s) => std::slice::from_ref(s),
                Policy::Many(v) => v.as_slice(),
            };
            let server = self.pool(urls, routed, offline).await?;
            let entry = PolicyEntry {
                nameservers: server.main_nameservers().to_vec(),
            };
            if let Some(group) = filters::group(key) {
                for matcher in self.domain_matchers(group, sites)? {
                    policy.insert_matcher(matcher, entry.clone());
                }
            } else {
                ensure!(!key.contains(':'), "unsupported DNS policy");
                for name in key.split(',').map(str::trim) {
                    ensure!(!name.is_empty(), "empty DNS policy");
                    policy.insert_wildcard(name, entry.clone());
                }
            }
        }
        let filter = if self.fallback.is_empty() {
            None
        } else {
            let f = &self.fallback_filter;
            let mut domain = DomainTrie::new();
            for name in &f.domain {
                ensure!(domain.insert_overwrite(name, ()), "bad fallback domain")
            }
            Some(FallbackFilter {
                geoip_enabled: self.needs_geoip(),
                geoip_code: self.geoip_code().unwrap_or("CN").to_ascii_uppercase(),
                ipcidr: f.ipcidr.clone(),
                domain,
                sites: f
                    .geosite
                    .iter()
                    .map(|name| filters::site(sites, name))
                    .collect::<Result<_>>()?,
                geoip_reader: geo.map(|db| db as Arc<dyn meow_dns::resolver::GeoIpFilter>),
            })
        };
        let main = if self.nameserver.is_empty() {
            vec![NameServerEntry::parse("system")?]
        } else {
            self.upstreams(&self.nameserver, routed)?
        };
        let mut r = Resolver::new_with_bootstrap_with_proxies(
            main,
            self.upstreams(&self.fallback, routed)?,
            entries(&self.default_nameserver, &Map::new())?,
            self.mode()?,
            self.static_hosts.clone(),
            self.use_hosts != Some(false),
            self.ipv6.unwrap_or(false),
            (!self.nameserver_policy.is_empty()).then_some(policy),
            filter,
            routed,
            offline,
        )
        .await?;
        if !self.fallback.is_empty() {
            r.set_mihomo_fallback(self.fallback_lazy_query);
        }
        if self.use_hosts != Some(false) && self.use_system_hosts != Some(false) {
            r.set_system_hosts(Some(Arc::new(SystemHosts::new())))
        }
        if !self.direct_nameserver.is_empty() {
            let direct = self.pool(&self.direct_nameserver, map, offline).await?;
            if self.direct_nameserver_follow_policy {
                r.set_direct_with_shared_policy(direct);
            } else {
                r.set_direct_resolver(Arc::new(direct));
            }
        }
        if let Some(pool) = self.fake_pool()? {
            let range = ipnet::IpNet::V4(pool);
            let persistent = persistent && !offline;
            r.set_fakeip_v4(
                match previous
                    .and_then(|r| r.fakeip_pool_over(range))
                    .filter(|pool| pool.is_persistent() == persistent)
                {
                    Some(pool) => pool,
                    None if persistent => {
                        let path = root.join(format!(
                            ".seoto-fakeip-{}-{}.json",
                            range.network(),
                            range.prefix_len()
                        ));
                        match path.symlink_metadata() {
                            Ok(m) => ensure!(m.is_file(), "unsafe fake-IP file"),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.into()),
                        }
                        let store = meow_dns::FileStore::open_deferred_async(path).await?;
                        Arc::new(Pool::new(range, Arc::new(store))?)
                    }
                    None => Arc::new(Pool::in_memory(range, 1 << 20).context("bad fake-ip-range")?),
                },
            );
            r.set_fakeip_skipper(self.skipper(sites)?);
            if let Some(ttl) = self.fake_ip_ttl {
                r.set_fakeip_ttl(Duration::from_secs(ttl.into()))
            }
        }
        if let Some(old) = previous.filter(|_| equivalent) {
            r.inherit_answer_cache(old);
        }
        Ok(Arc::new(r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_policy_shares_matchers_but_isolates_answers_across_reload() {
        async fn stage(
            follow: Option<bool>,
            upstream: &str,
            old: Option<&crate::Engine>,
        ) -> Arc<crate::Engine> {
            let mut profile = serde_json::json!({
                "rules":["MATCH,DIRECT"],
                "dns":{
                    "enable":true, "use-system-hosts":false,
                    "nameserver":["127.0.0.1:10001"],
                    "direct-nameserver":["127.0.0.1:10002"],
                    "nameserver-policy":{"+.policy.test":upstream}
                }
            });
            if let Some(value) = follow {
                profile["dns"]["direct-nameserver-follow-policy"] = value.into();
            }
            let mut p = serde_json::from_value(profile).unwrap();
            crate::Engine::stage(&mut p, Path::new("."), true, old, None)
                .await
                .unwrap()
                .0
        }

        let host = "a.policy.test";
        let ns = "127.0.0.1:10003";
        let ttl = Duration::from_secs(300);
        let main_ip = "192.0.2.1".parse().unwrap();
        let direct_ip = "192.0.2.2".parse().unwrap();
        let absent = stage(None, ns, None).await;
        let direct = absent.resolver.direct_resolver().unwrap();
        assert!(direct.nameserver_policy().is_none());
        direct.preload_cache(host, &[direct_ip], ttl);
        let off = stage(Some(false), ns, Some(&absent)).await;
        let direct = off.resolver.direct_resolver().unwrap();
        assert!(direct.nameserver_policy().is_none());
        assert_eq!(direct.resolve_ips_local(host), Some(vec![direct_ip]));
        assert_eq!(off.resolver.resolve_ips_local(host), None);

        let on = stage(Some(true), ns, Some(&off)).await;
        let main = &on.resolver;
        let direct = main.direct_resolver().unwrap();
        let shared = direct.nameserver_policy().unwrap();
        assert!(std::ptr::eq(main.nameserver_policy().unwrap(), shared));
        assert!(shared.lookup(host).is_some());
        assert!(shared.lookup("unmatched.test").is_none());
        main.preload_cache(host, &[main_ip], ttl);
        assert_eq!(direct.resolve_ips_local(host), None);
        direct.preload_cache(host, &[direct_ip], ttl);

        let same = stage(Some(true), ns, Some(&on)).await;
        let main = &same.resolver;
        let direct = main.direct_resolver().unwrap();
        assert_eq!(main.resolve_ips_local(host), Some(vec![main_ip]));
        assert_eq!(direct.resolve_ips_local(host), Some(vec![direct_ip]));
        for changed in [
            stage(Some(false), ns, Some(&same)).await,
            stage(Some(true), "127.0.0.1:10004", Some(&same)).await,
        ] {
            let direct = changed.resolver.direct_resolver().unwrap();
            assert_eq!(direct.resolve_ips_local(host), None);
        }
        main.clear_cache();
        assert_eq!(main.resolve_ips_local(host), None);
        assert_eq!(direct.resolve_ips_local(host), None);
    }

    #[test]
    fn only_active_fake_ip_pools_are_protected_by_tun() {
        let mut d: Dns = serde_saphyr::from_str("enable: true\nenhanced-mode: fake-ip").unwrap();
        assert_eq!(
            d.fake_pool().unwrap(),
            Some("198.18.0.0/16".parse().unwrap())
        );
        d.fake_ip_range = Some("192.0.2.1/24".parse().unwrap());
        assert_eq!(
            d.fake_pool().unwrap(),
            Some("192.0.2.0/24".parse().unwrap())
        );
        d.enhanced_mode = Some("redir-host".into());
        assert!(d.fake_pool().unwrap().is_none());
        d.enhanced_mode = Some("fake-ip".into());
        d.enable = false;
        assert!(d.fake_pool().unwrap().is_none());
    }

    #[tokio::test]
    async fn full_pool_and_filter() {
        let d:Dns=serde_saphyr::from_str("enable: true\nenhanced-mode: fake-ip\nfake-ip-filter: ['+.local']\nnameserver: [1.1.1.1]").unwrap();
        let r = d
            .resolver(
                Path::new("."),
                &mut crate::rules::SiteIndex::new(Path::new(".")),
                None,
                &Map::new(),
                true,
                None,
                false,
                false,
                None,
            )
            .await
            .unwrap();
        assert!(!r.fake_ip_active_for("x.local"));
        assert!(r.fake_ip_active_for("x.test"));
        let pool = r
            .fakeip_pool_over("198.18.0.1/16".parse().unwrap())
            .unwrap();
        let mut seen = std::collections::HashSet::new();
        for i in 0..65531 {
            let ip = pool.lookup(&format!("a{i}.test")).unwrap();
            assert!(seen.insert(ip))
        }
        for n in seen {
            let h = pool.look_back(n).unwrap();
            assert_eq!(pool.lookup(&h), Some(n))
        }
    }
    #[test]
    fn prefer_h3_respects_per_resolver_choices() {
        use meow_dns::{H3Policy, NameServerUrl};
        let d = Dns {
            prefer_h3: true,
            ..Default::default()
        };
        let choices = d
            .upstreams(
                &[
                    "https://192.0.2.1/dns-query".into(),
                    "https://192.0.2.2/dns-query#h3=false".into(),
                    "https://192.0.2.3/dns-query#h3=true".into(),
                ],
                &Map::new(),
            )
            .unwrap();
        for (ns, expected) in choices
            .iter()
            .zip([H3Policy::Prefer, H3Policy::Off, H3Policy::Force])
        {
            assert!(matches!(&ns.url,NameServerUrl::Https{h3,..} if *h3==expected));
        }
        assert!(
            d.upstreams(&["192.0.2.1#h3=true".into()], &Map::new())
                .is_err()
        );
    }

    #[test]
    fn unknown_tag_fails_closed() {
        assert!(entries(&["https://1.1.1.1/dns-query#missing".into()], &Map::new()).is_err());
    }
}
