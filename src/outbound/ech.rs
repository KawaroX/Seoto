//! One lazy HTTPS-RR lookup per configured ECH name and TTL. No timers run
//! while the node is unused. A failed lookup never authorizes plaintext SNI.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use futures::{
    FutureExt, StreamExt,
    future::{AbortHandle, Abortable, Aborted, BoxFuture, WeakShared},
    stream,
};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Name, RData, RecordType, rdata::svcb::SvcParamValue},
};
use meow_dns::{DnsClient, NameServerEntry, NameServerUrl, Resolver};
use meow_transport::tls::ensure_ech_config_list_usable;

pub struct EchDns {
    entries: Mutex<HashMap<Name, Arc<Query>>>,
    clients: Vec<Arc<DnsClient>>,
    // Only an explicit, entirely unproxied DoH bootstrap pool can overlap
    // peer resolution. Never speculate through system DNS or a named hop.
    peer_resolver: Option<Arc<Resolver>>,
    pub(crate) independent_bootstrap: bool,
}

pub(super) struct Query {
    name: Name,
    cache: Mutex<Cache>,
}

type Fetch = BoxFuture<'static, Result<Option<Arc<[u8]>>, Aborted>>;

#[derive(Default)]
enum Cache {
    #[default]
    Empty,
    // Only live callers own the request. Losing one caller cannot restart
    // the lookup, and losing all of them cancels it without a detached task.
    Pending {
        work: WeakShared<Fetch>,
        abort: AbortHandle,
        preparation: bool,
        previous: Option<Arc<[u8]>>,
    },
    Answer {
        expires: Instant,
        config: Arc<[u8]>,
    },
    Failed {
        expires: Instant,
        previous: Option<Arc<[u8]>>,
    },
}

impl Cache {
    fn last_key(&self) -> Option<&Arc<[u8]>> {
        match self {
            Self::Answer { config, .. } => Some(config),
            Self::Failed { previous, .. } | Self::Pending { previous, .. } => previous.as_ref(),
            Self::Empty => None,
        }
    }
}

/// The last validated answer can identify a live session after its DNS
/// TTL, but only a current answer can authorize a new handshake.
pub(super) enum H3Key {
    Current(Arc<[u8]>),
    SessionOnly(Arc<[u8]>),
}

impl EchDns {
    pub fn new(resolver: Arc<Resolver>, proxy_servers: &[String]) -> Result<Arc<Self>> {
        Self::for_engine(resolver, proxy_servers, false)
    }

    pub fn for_engine(
        resolver: Arc<Resolver>,
        proxy_servers: &[String],
        dedicated: bool,
    ) -> Result<Arc<Self>> {
        // This is the independent bootstrap resolver, never the policy
        // resolver that may itself depend on the node being constructed.
        // Reuse its clients (including their DoH sessions and bootstrap IPs).
        let pool = resolver.main_nameservers();
        let mut numeric = true;
        let clients = if proxy_servers.is_empty() {
            pool.to_vec()
        } else if pool.len() != proxy_servers.len() {
            Vec::new()
        } else {
            proxy_servers
                .iter()
                .zip(pool)
                .filter_map(|(server, client)| {
                    // The bootstrap resolver already applied the per-server
                    // HTTP/3 policy. This option is not a proxy tag.
                    let url = match server.split_once('#') {
                        Some((url, "h3=true" | "h3=false" | "h3=prefer")) => url,
                        Some(_) => return None,
                        None => server,
                    };
                    let entry = NameServerEntry::parse(url).ok()?;
                    numeric &= matches!(
                        entry.url,
                        NameServerUrl::Https {
                            addr: meow_dns::HostOrIp::Ip(_),
                            ..
                        }
                    );
                    (matches!(entry.url, NameServerUrl::Https { .. })
                        && entry.proxy.is_none()
                        && !client.is_proxied())
                    .then(|| Arc::clone(client))
                })
                .collect()
        };
        let peer_resolver =
            (dedicated && !proxy_servers.is_empty() && clients.len() == proxy_servers.len())
                .then_some(resolver);
        Ok(Arc::new(Self {
            entries: Mutex::new(HashMap::new()),
            clients,
            independent_bootstrap: numeric && peer_resolver.is_some(),
            peer_resolver,
        }))
    }

    pub(super) fn can_overlap_peer(&self, server: &str, direct_h3: bool) -> bool {
        direct_h3
            && self.peer_resolver.is_some()
            && meow_common::metadata_ip_literal(server).is_none()
    }

    /// Each configured adapter and pending preparation owns its query.
    /// On reload, discard only names no longer used by any generation.
    /// Holding the map lock excludes a concurrent lookup acquiring a new Arc.
    pub(crate) fn retire_unused(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, query| Arc::strong_count(query) > 1);
    }

    /// Called after replacing the physical binding and retiring the DNS pools.
    /// A validated, unexpired answer remains usable across the transition.
    /// Retire a shared query once per name, not once per proxy using it.
    pub(crate) fn network_changed(&self) {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        for query in entries.values() {
            let mut state = query
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*state {
                Cache::Answer { expires, .. } if *expires > now => continue,
                Cache::Pending { abort, .. } => abort.abort(),
                _ => {}
            }
            *state = Cache::Empty;
        }
    }

    pub(super) fn query(&self, name: &str) -> Result<Arc<Query>> {
        ensure!(
            !self.clients.is_empty(),
            "ECH requires an eligible bootstrap DNS resolver"
        );
        let mut name = Name::from_ascii(name)
            .map_err(|_| anyhow!("invalid ECH query name"))?
            .to_lowercase();
        ensure!(!name.is_root(), "invalid ECH query name");
        name.set_fqdn(true);
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(map
            .entry(name.clone())
            .or_insert_with(|| {
                Arc::new(Query {
                    name,
                    cache: Default::default(),
                })
            })
            .clone())
    }

    async fn fetch(&self, name: &Name) -> Option<(Arc<[u8]>, Duration)> {
        // Race in pairs. Ignore empty, unrelated and malformed answers,
        // including a fast negative result from one of the two resolvers.
        let mut pending = stream::iter(self.clients.iter().cloned())
            .map(|client| async move {
                let mut path = Lookup::new(name);
                loop {
                    let msg = client
                        .query_name(path.owner(), RecordType::HTTPS)
                        .await
                        .ok()?;
                    match path.read(&msg)? {
                        Step::More => continue,
                        Step::Answer(bytes, ttl) => return Some((bytes, ttl)),
                    }
                }
            })
            .buffer_unordered(2);
        // Start both direct, numeric DoH dials before doing any certificate
        // work. While they wait, parse roots and initialize the shared TLS
        // context used by a direct DoH dial already in this first pair.
        // No extra request, task, or initialization on an idle subscription.
        let mut prepare_roots = self.independent_bootstrap;
        while let Some(answer) = std::future::poll_fn(|cx| {
            let result = pending.poll_next_unpin(cx);
            if prepare_roots && result.is_pending() {
                prepare_roots = false;
                let _ = meow_transport::tls::mozilla_roots();
                let _ = self.clients.iter().take(2).any(|c| c.prepare_direct_doh());
            }
            result
        })
        .await
        {
            if answer.is_some() {
                return answer;
            }
        }
        None
    }
}

impl Query {
    pub(super) fn h3_key(&self) -> Option<H3Key> {
        let state = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*state {
            Cache::Answer { expires, config } if *expires > Instant::now() => {
                Some(H3Key::Current(config.clone()))
            }
            _ => state.last_key().cloned().map(H3Key::SessionOnly),
        }
    }

    /// Poll the actual dial first. If it stalls on ECH, run the independent
    /// A/AAAA lookup in the same task. The H3 layer still resolves normally,
    /// joining this resolver's pending lookup or reading its TTL-bound cache.
    /// No address is copied into transport state, even across network resets.
    pub(super) async fn overlap_peer<T>(
        &self,
        dns: &EchDns,
        server: &str,
        dial: impl Future<Output = T>,
    ) -> T {
        tokio::pin!(dial);
        tokio::select! {
            biased;
            result = &mut dial => return result,
            _ = async {
                let Some(resolver) = &dns.peer_resolver else { return; };
                if meow_common::socket_protect::in_dns_via_proxy_dial()
                    || meow_common::socket_protect::in_proxy_server_resolution() {
                    return;
                }
                let pending = matches!(
                    &*self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                    Cache::Pending { work, .. } if work.upgrade().is_some()
                );
                if pending {
                    let _ = resolver.resolve_ips_for_proxy_server(server).await;
                }
            } => {}
        }
        dial.await
    }

    pub(super) async fn resolve(
        self: &Arc<Self>,
        dns: &Arc<EchDns>,
    ) -> meow_common::Result<Arc<[u8]>> {
        self.request(true, || {
            let dns = Arc::clone(dns);
            let name = self.name.clone();
            async move { dns.fetch(&name).await }
        })
        .await
    }

    pub(super) fn prepare(self: &Arc<Self>, dns: &Arc<EchDns>) -> Option<BoxFuture<'static, ()>> {
        {
            let state = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*state {
                Cache::Answer { expires, .. } | Cache::Failed { expires, .. }
                    if *expires > Instant::now() =>
                {
                    return None;
                }
                Cache::Pending { work, .. } if work.upgrade().is_some() => return None,
                _ => {}
            }
        }
        let query = Arc::clone(self);
        let dns = Arc::clone(dns);
        Some(Box::pin(async move {
            let _ = query
                .request(false, || {
                    let dns = Arc::clone(&dns);
                    let name = query.name.clone();
                    async move { dns.fetch(&name).await }
                })
                .await;
        }))
    }

    #[cfg(test)]
    async fn resolve_with<F>(
        self: &Arc<Self>,
        fetch: impl FnOnce() -> F,
    ) -> meow_common::Result<Arc<[u8]>>
    where
        F: Future<Output = Option<(Arc<[u8]>, Duration)>> + Send + 'static,
    {
        let mut once = Some(fetch);
        self.request(true, || once.take().expect("unexpected repeated lookup")())
            .await
    }

    async fn request<F>(
        self: &Arc<Self>,
        cache_failure: bool,
        fetch: impl FnMut() -> F,
    ) -> meow_common::Result<Arc<[u8]>>
    where
        F: Future<Output = Option<(Arc<[u8]>, Duration)>> + Send + 'static,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        self.request_until(cache_failure, fetch, deadline).await
    }

    async fn request_until<F>(
        self: &Arc<Self>,
        cache_failure: bool,
        mut fetch: impl FnMut() -> F,
        deadline: tokio::time::Instant,
    ) -> meow_common::Result<Arc<[u8]>>
    where
        F: Future<Output = Option<(Arc<[u8]>, Duration)>> + Send + 'static,
    {
        let unavailable =
            || meow_common::MeowError::Proxy("required ECH configuration unavailable".into());
        // A foreground request that arrived during a failed preparation
        // gets the same one real lookup as a request arriving just after
        // that failure. Keep it inside the original caller's budget and
        // rejoin the cache under its lock so all waiters share the retry.
        let mut retry = false;
        let mut retried_preparation = false;
        loop {
            let (pending, preparation, joined) = {
                let mut state = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let existing = match &*state {
                    Cache::Answer { expires, config } if *expires > Instant::now() => {
                        return Ok(config.clone());
                    }
                    Cache::Failed { expires, .. } if *expires > Instant::now() => {
                        return Err(unavailable());
                    }
                    Cache::Pending {
                        work, preparation, ..
                    } => work.upgrade().map(|job| (job, *preparation, true)),
                    _ => None,
                };
                existing.unwrap_or_else(|| {
                    let query = Arc::clone(self);
                    // One deadline for the whole lookup, including any handoff
                    // from a cancelled health check to a waiting user connection.
                    let lookup = tokio::time::timeout_at(deadline, fetch());
                    let (abort, registration) = AbortHandle::new_pair();
                    let token = abort.clone();
                    let request = async move {
                        let reply = Abortable::new(lookup, registration).await?;
                        let (config, ttl) = match reply.ok().flatten() {
                            Some((bytes, ttl)) => (Some(bytes), ttl),
                            // A failed warm-up must not suppress a user retry.
                            None if !cache_failure => (None, Duration::ZERO),
                            None => (None, Duration::from_secs(1)),
                        };
                        let mut state = query
                            .cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        // Abortable may have finished its poll concurrently
                        // with a reset. Check again under the publication lock.
                        if token.is_aborted() {
                            return Err(Aborted);
                        }
                        let expires = Instant::now() + ttl;
                        *state = match &config {
                            Some(list) => Cache::Answer {
                                expires,
                                config: list.clone(),
                            },
                            None => Cache::Failed {
                                expires,
                                previous: state.last_key().cloned(),
                            },
                        };
                        Ok(config)
                    }
                    .boxed()
                    .shared();
                    *state = Cache::Pending {
                        work: request.downgrade().expect("unpolled ECH lookup"),
                        abort,
                        preparation: !cache_failure,
                        previous: state.last_key().cloned(),
                    };
                    (request, !cache_failure, false)
                })
            };
            // Only a retry joining someone else's newer query can inherit
            // a deadline later than its own. Never cancel the other waiters.
            let result = if retry && joined {
                tokio::time::timeout_at(deadline, pending)
                    .await
                    .map_err(|_| unavailable())?
            } else {
                pending.await
            };
            match result {
                Ok(Some(answer)) => return Ok(answer),
                // Only active foreground DNS callers follow the new uplink.
                // A cancelled speculative preparation stays cancelled.
                Err(Aborted) if cache_failure => {}
                Ok(None) if cache_failure && preparation && !retried_preparation => {
                    retried_preparation = true;
                }
                _ => return Err(unavailable()),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(unavailable());
            }
            retry = true;
        }
    }
}

// Keep one alias path per resolver, including across replies. An alias
// affects only the HTTPS RR lookup, never the QUIC peer, SNI or trust store.
// There is one outer request deadline, even for multiple chained aliases.
struct Lookup {
    path: Vec<Name>,
    ttl: u32,
}
enum Step {
    More,
    Answer(Arc<[u8]>, Duration),
}
impl Lookup {
    fn new(query: &Name) -> Self {
        Self {
            path: vec![query.clone()],
            ttl: u32::MAX,
        }
    }
    fn owner(&self) -> &Name {
        self.path.last().unwrap()
    }
    fn follow(&mut self, target: &Name, ttl: u32) -> Option<()> {
        if self.path.len() >= 9 || target.is_root() || self.path.contains(target) {
            return None;
        }
        self.path.push(target.clone());
        self.ttl = self.ttl.min(ttl);
        Some(())
    }
    fn read(&mut self, msg: &Message) -> Option<Step> {
        if msg.metadata.response_code != ResponseCode::NoError || msg.metadata.truncation {
            return None;
        }
        let initial = self.path.len();
        loop {
            let owner = self.owner();
            // Resolve the DNS owner before interpreting its HTTPS RRset.
            // An unrelated or stale AliasMode RR must not mask a CNAME.
            let alias = msg
                .answers
                .iter()
                .find_map(|rr| match &rr.data {
                    RData::CNAME(c) if &rr.name == owner => Some((&c.0, rr.ttl)),
                    _ => None,
                })
                .or_else(|| {
                    msg.answers.iter().find_map(|rr| match &rr.data {
                        RData::HTTPS(r) if &rr.name == owner && r.0.svc_priority == 0 => {
                            Some((&r.0.target_name, rr.ttl))
                        }
                        _ => None,
                    })
                });
            if let Some((next, seconds)) = alias {
                self.follow(next, seconds)?;
            } else {
                break;
            }
        }
        let owner = self.owner();
        let ttl = self.ttl;
        let service = msg
            .answers
            .iter()
            .filter_map(|rr| {
                if &rr.name != owner {
                    return None;
                }
                let RData::HTTPS(record) = &rr.data else {
                    return None;
                };
                if record.0.svc_priority == 0 {
                    return None;
                }
                let bytes = record.0.svc_params.iter().find_map(|(_, v)| match v {
                    SvcParamValue::EchConfigList(list)
                        if ensure_ech_config_list_usable(&list.0).is_ok() =>
                    {
                        Some(list.0.as_slice())
                    }
                    _ => None,
                })?;
                Some((record.0.svc_priority, bytes, rr.ttl.min(ttl)))
            })
            .min_by_key(|(priority, _, _)| *priority)
            .map(|(_, bytes, secs)| {
                Step::Answer(Arc::from(bytes), Duration::from_secs(u64::from(secs)))
            });
        service.or_else(|| (self.path.len() != initial).then_some(Step::More))
    }
}

#[cfg(test)]
fn extract(msg: &Message, query: &Name) -> Option<(Arc<[u8]>, Duration)> {
    match Lookup::new(query).read(msg)? {
        Step::Answer(bytes, ttl) => Some((bytes, ttl)),
        Step::More => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, OpCode},
        rr::{
            Record,
            rdata::{
                CNAME, HTTPS,
                svcb::{EchConfigList, SVCB, SvcParamKey},
            },
        },
    };

    #[test]
    fn prepare_tls_only_for_the_direct_doh_transport() {
        let addr = "192.0.2.1:443".parse().unwrap();
        assert!(!DnsClient::udp(addr).prepare_direct_doh());
        assert!(!DnsClient::dot(addr, "dns.test").prepare_direct_doh());
        assert!(!DnsClient::doh3(addr, "dns.test", "/dns-query").prepare_direct_doh());
        assert!(!DnsClient::doh3_force(addr, "dns.test", "/dns-query").prepare_direct_doh());
        #[cfg(debug_assertions)]
        assert!(
            !DnsClient::doh(addr, "dns.test", "/dns-query")
                .with_tls_additional_roots(vec![0])
                .prepare_direct_doh()
        );
        for host in ["dns.test", "other.test"] {
            assert!(DnsClient::doh(addr, host, "/dns-query").prepare_direct_doh());
        }
    }

    // Synthetic public parameters for parsing only. No live certificate or
    // subscription content is needed to exercise the RR selection path.
    fn fixture() -> Vec<u8> {
        let mut body = vec![1, 0, 32, 0, 32];
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[0, 4, 0, 1, 0, 1, 32, 14]);
        body.extend_from_slice(b"public.example");
        body.extend_from_slice(&[0, 0]);
        let mut encoded = vec![0, body.len() as u8 + 4, 0xfe, 0x0d, 0, body.len() as u8];
        encoded.extend(body);
        encoded
    }
    fn record(owner: Name, priority: u16, bytes: Vec<u8>) -> Record {
        let svcb = SVCB::new(
            priority,
            Name::root(),
            vec![(
                SvcParamKey::EchConfigList,
                SvcParamValue::EchConfigList(EchConfigList(bytes)),
            )],
        );
        Record::from_rdata(owner, 120, RData::HTTPS(HTTPS(svcb)))
    }
    #[test]
    fn ech_owner_priority_and_cname_ttl() {
        let name = Name::from_ascii("a.example.").unwrap();
        let alias = Name::from_ascii("b.example.").unwrap();
        let mut msg = Message::new(123, MessageType::Response, OpCode::Query);
        msg.add_answer(record(alias.clone(), 1, fixture()));
        msg.add_answer(record(name.clone(), 0, fixture()));
        msg.add_answer(record(name.clone(), 1, vec![1, 2, 3]));
        assert!(extract(&msg, &name).is_none());
        msg.add_answer(Record::from_rdata(
            name.clone(),
            35,
            RData::CNAME(CNAME(alias)),
        ));
        let (config, ttl) = extract(&msg, &name).unwrap();
        assert_eq!(config.as_ref(), fixture());
        assert_eq!(ttl, Duration::from_secs(35));
        msg.metadata.truncation = true;
        assert!(extract(&msg, &name).is_none());
    }

    #[test]
    fn alias_mode_and_cname_chain_cross_answers_with_one_ttl_bound() {
        let a = Name::from_ascii("a.example.").unwrap();
        let b = Name::from_ascii("b.example.").unwrap();
        let c = Name::from_ascii("c.example.").unwrap();
        let reply = || Message::new(7, MessageType::Response, OpCode::Query);
        let mut first = reply();
        first.add_answer(Record::from_rdata(
            a.clone(),
            19,
            RData::HTTPS(HTTPS(SVCB::new(0, b.clone(), vec![]))),
        ));
        first.add_answer(record(a.clone(), 1, fixture()));
        let mut path = Lookup::new(&a);
        assert!(matches!(path.read(&first), Some(Step::More)));
        assert_eq!(path.owner(), &b);
        let mut next = reply();
        next.add_answer(Record::from_rdata(
            b.clone(),
            7,
            RData::CNAME(CNAME(c.clone())),
        ));
        assert!(matches!(path.read(&next), Some(Step::More)));
        assert_eq!(path.owner(), &c);
        let mut last = reply();
        last.add_answer(record(c.clone(), 1, fixture()));
        let Some(Step::Answer(config, ttl)) = path.read(&last) else {
            panic!("missing ECH")
        };
        assert_eq!(ttl, Duration::from_secs(7));
        assert_eq!(&*config, fixture());
        let mut cycle = reply();
        cycle.add_answer(Record::from_rdata(c, 1, RData::CNAME(CNAME(a.clone()))));
        assert!(path.read(&cycle).is_none());
        let mut long = Lookup::new(&a);
        for n in 0..8 {
            long.follow(&Name::from_ascii(format!("n{n}.example.")).unwrap(), 1)
                .unwrap();
        }
        assert!(long.follow(&b, 1).is_none());
        assert!(Lookup::new(&a).follow(&Name::root(), 1).is_none());
    }

    #[test]
    fn bootstrap_h3_option_preserves_client_and_proxy_tag_does_not() {
        let client = Arc::new(DnsClient::doh(
            "192.0.2.1:443".parse().unwrap(),
            "test.example",
            "/dns-query",
        ));
        let resolver = Arc::new(Resolver::from_clients(vec![client.clone()], false));
        for policy in ["true", "false", "prefer"] {
            let dns = EchDns::new(
                resolver.clone(),
                &[format!("https://192.0.2.1/dns-query#h3={policy}")],
            )
            .unwrap();
            assert!(Arc::ptr_eq(&client, &dns.clients[0]));
            assert!(!dns.independent_bootstrap);
            let dedicated = EchDns::for_engine(
                resolver.clone(),
                &[format!("https://192.0.2.1/dns-query#h3={policy}")],
                true,
            )
            .unwrap();
            assert!(dedicated.independent_bootstrap);
        }
        for upstream in [
            "https://test.example/dns-query",
            "https://192.0.2.1/dns-query#via",
            "192.0.2.1",
            "system",
        ] {
            let dns = EchDns::for_engine(resolver.clone(), &[upstream.into()], true).unwrap();
            assert!(!dns.independent_bootstrap);
        }
        assert!(
            EchDns::new(resolver, &["https://192.0.2.1/dns-query#via".into()])
                .unwrap()
                .clients
                .is_empty()
        );
    }

    #[tokio::test]
    async fn ech_reuses_bootstrap_clients_and_shares_records() {
        let client = Arc::new(DnsClient::doh(
            "192.0.2.1:443".parse().unwrap(),
            "test.example",
            "/dns-query",
        ));
        let resolver = Arc::new(Resolver::from_clients(vec![client.clone()], false));
        let dns = EchDns::new(resolver, &["https://192.0.2.1/dns-query".into()]).unwrap();
        assert!(Arc::ptr_eq(&client, &dns.clients[0]));
        let query = dns.query("a.example.").unwrap();
        let same = dns.query("A.example").unwrap();
        assert!(Arc::ptr_eq(&query, &same));
        let bytes = Arc::from(fixture());
        *query.cache.lock().unwrap() = Cache::Answer {
            expires: Instant::now() + Duration::from_secs(30),
            config: Arc::clone(&bytes),
        };
        assert!(Arc::ptr_eq(&bytes, &same.resolve(&dns).await.unwrap()));
    }

    fn new_query() -> Arc<Query> {
        Arc::new(Query {
            name: Name::from_ascii("name.example.").unwrap(),
            cache: Default::default(),
        })
    }

    fn test_pool() -> Arc<EchDns> {
        // Only injected fetch futures are used by the network transition tests.
        let client = Arc::new(DnsClient::udp("127.0.0.1:9".parse().unwrap()));
        EchDns::new(Arc::new(Resolver::from_clients(vec![client], false)), &[]).unwrap()
    }

    #[tokio::test]
    async fn reload_reclaims_only_unreferenced_ech_names() {
        let dns = test_pool();
        let live = dns.query("active.example").unwrap();
        let saved = live
            .resolve_with(|| async { Some((Arc::from(fixture()), Duration::from_secs(30))) })
            .await
            .unwrap();
        let work = dns.query("pending.example").unwrap().prepare(&dns).unwrap();
        for i in 0..512 {
            let stale = dns.query(&format!("old-{i}.example")).unwrap();
            let weak = Arc::downgrade(&stale);
            drop(stale);
            dns.retire_unused();
            assert!(weak.upgrade().is_none());
            assert_eq!(dns.entries.lock().unwrap().len(), 2);
        }
        drop(work);
        dns.retire_unused();
        assert_eq!(dns.entries.lock().unwrap().len(), 1);
        let same = dns.query("ACTIVE.example.").unwrap();
        assert!(Arc::ptr_eq(&live, &same));
        let hit = same
            .resolve_with(|| async { panic!("cache miss") })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&hit, &saved));
    }

    #[tokio::test]
    async fn network_change_keeps_fresh_answers_and_releases_negative_cache() {
        let dns = test_pool();
        let valid = dns.query("valid.example").unwrap();
        let expired = dns.query("expired.example").unwrap();
        let failed = dns.query("failed.example").unwrap();
        let saved = valid
            .resolve_with(|| async { Some((Arc::from(fixture()), Duration::from_secs(30))) })
            .await
            .unwrap();
        expired
            .resolve_with(|| async { Some((Arc::from(fixture()), Duration::ZERO)) })
            .await
            .unwrap();
        assert!(failed.resolve_with(|| async { None }).await.is_err());
        dns.network_changed();
        assert!(expired.h3_key().is_none());
        let hit = valid
            .resolve_with(|| async { panic!("fresh answer discarded") })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&saved, &hit));
        assert!(
            failed
                .resolve_with(|| async { Some((Arc::from(fixture()), Duration::from_secs(30))) })
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn new_network_never_waits_for_old_dns_and_old_callers_rejoin() {
        let dns = test_pool();
        let query = dns.query("name.example").unwrap();
        let (old_tx, old_rx) = tokio::sync::oneshot::channel();
        let mut old = Box::pin(query.resolve_with(|| async move { old_rx.await.unwrap() }));
        let mut follower = Box::pin(query.resolve_with(|| async { panic!("extra lookup") }));
        assert!(futures::poll!(&mut old).is_pending());
        assert!(futures::poll!(&mut follower).is_pending());
        dns.network_changed();
        // Start a new request before any waiter polls the aborted operation.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut current = Box::pin(query.resolve_with(|| async move { rx.await.unwrap() }));
        assert!(futures::poll!(&mut current).is_pending());
        assert!(futures::poll!(&mut old).is_pending());
        assert!(futures::poll!(&mut follower).is_pending());
        assert!(old_tx.is_closed());
        let bytes: Arc<[u8]> = Arc::from(fixture());
        tx.send(Some((bytes.clone(), Duration::from_secs(30))))
            .unwrap();
        for answer in [old.await, current.await, follower.await] {
            assert!(Arc::ptr_eq(&answer.unwrap(), &bytes));
        }
    }

    #[tokio::test]
    async fn network_change_cannot_extend_a_waiter_or_cancel_a_newer_caller() {
        let dns = test_pool();
        let query = dns.query("handoff.example").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let mut old = Box::pin(query.request_until(true, std::future::pending, deadline));
        assert!(futures::poll!(&mut old).is_pending());
        dns.network_changed();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut next = Box::pin(query.resolve_with(|| async move { rx.await.unwrap() }));
        assert!(futures::poll!(&mut next).is_pending());
        let err = tokio::time::timeout(Duration::from_secs(2), old)
            .await
            .unwrap();
        assert!(err.is_err());
        assert!(tokio::time::Instant::now() >= deadline);
        tx.send(Some((Arc::from(fixture()), Duration::from_secs(30))))
            .unwrap();
        assert_eq!(next.await.unwrap().as_ref(), fixture());
    }

    #[tokio::test]
    async fn reset_during_last_poll_cannot_publish_old_success_or_failure() {
        for success in [false, true] {
            let dns = test_pool();
            let query = dns.query("peer.example").unwrap();
            let expected: Arc<[u8]> = Arc::from(fixture());
            let new = expected.clone();
            let same = query.clone();
            let result = query
                .resolve_with(|| async move {
                    // Finish the old fetch in the very poll that raced the reset.
                    // Abortable alone can return Ready in this case.
                    dns.network_changed();
                    same.resolve_with(|| async move { Some((new, Duration::from_secs(30))) })
                        .await
                        .unwrap();
                    success.then(|| (Arc::from([9u8]), Duration::from_secs(30)))
                })
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&result, &expected));
            assert!(
                matches!(query.h3_key(), Some(H3Key::Current(key)) if Arc::ptr_eq(&key, &expected))
            );
        }
    }

    #[tokio::test]
    async fn only_foreground_dns_restarts_after_network_change() {
        let dns = test_pool();
        let query = dns.query("name.example").unwrap();
        let mut warm = Box::pin(query.request(false, std::future::pending));
        assert!(futures::poll!(&mut warm).is_pending());
        dns.network_changed();
        assert!(matches!(
            futures::poll!(&mut warm),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(matches!(*query.cache.lock().unwrap(), Cache::Empty));

        let mut calls = 0;
        let mut active = Box::pin(query.request(true, || {
            calls += 1;
            let initial = calls == 1;
            async move {
                if initial {
                    std::future::pending::<()>().await;
                }
                Some((Arc::from(fixture()), Duration::from_secs(30)))
            }
        }));
        assert!(futures::poll!(&mut active).is_pending());
        dns.network_changed();
        assert_eq!(active.await.unwrap().as_ref(), fixture());
        assert_eq!(calls, 2);
    }

    #[tokio::test]
    async fn only_the_most_recent_validated_key_can_identify_a_live_session() {
        let query = new_query();
        assert!(query.h3_key().is_none());
        let first = query
            .resolve_with(|| async { Some((Arc::from([1u8]), Duration::ZERO)) })
            .await
            .unwrap();
        assert!(matches!(query.h3_key(), Some(H3Key::SessionOnly(k)) if Arc::ptr_eq(&k, &first)));
        let second = query
            .resolve_with(|| async { Some((Arc::from([2u8]), Duration::ZERO)) })
            .await
            .unwrap();
        {
            let pending = query.resolve_with(std::future::pending);
            tokio::pin!(pending);
            assert!(futures::poll!(&mut pending).is_pending());
            assert!(
                matches!(query.h3_key(), Some(H3Key::SessionOnly(k)) if Arc::ptr_eq(&k, &second))
            );
        }
        assert!(query.resolve_with(|| async { None }).await.is_err());
        assert!(matches!(query.h3_key(), Some(H3Key::SessionOnly(k)) if Arc::ptr_eq(&k, &second)));
        assert!(
            query
                .resolve_with(|| async { panic!("negative cache miss") })
                .await
                .is_err()
        );
    }

    // Only this test binary can inject a DNS outage. The release executable
    // has no override for certificate checks, the ECH cache or the destination.
    #[tokio::test]
    #[ignore = "requires a private node on stdin via scripts/ech_live_check.py"]
    async fn live_h3_continues_through_ech_outage_until_reset() {
        use meow_common::{ConnType, Metadata, Network};
        use meow_transport::{
            Transport as _,
            tls::{TlsConfig, TlsLayer},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const HOST: &str = "cp.cloudflare.com";
        let p: crate::engine::Profile = serde_json::from_reader(std::io::stdin())
            .ok()
            .expect("private profile");
        assert_eq!(p.proxies.len(), 1);
        meow_common::set_global_interface_name(p.interface_name.as_deref());
        let bootstrap = p.dns.bootstrap(false).await.ok().expect("bootstrap");
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                bootstrap.clone(),
                Some(bootstrap.clone()),
            ),
        ));
        let dns = EchDns::for_engine(bootstrap, &p.dns.proxy_server_nameserver, true).unwrap();
        let proxy = crate::outbound::build(
            &p.proxies[0],
            &Default::default(),
            p.global_client_fingerprint.as_deref(),
            &dns,
        )
        .ok()
        .expect("direct H3 node");
        let meta = Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Socks5,
            host: HOST.into(),
            dst_port: 443,
            ..Default::default()
        };
        let get = || async {
            let conn = proxy.dial_tcp(&meta).await.ok().expect("user dial");
            let mut stream = TlsLayer::new(&TlsConfig::new(HOST.to_owned()))
                .unwrap()
                .connect(Box::new(conn))
                .await
                .ok()
                .expect("verified destination TLS");
            stream.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n")
                .await.unwrap();
            stream.flush().await.unwrap();
            let mut status = [0; 12];
            stream.read_exact(&mut status).await.unwrap();
            assert!(&status == b"HTTP/1.1 204" || &status == b"HTTP/1.0 204");
        };
        tokio::time::timeout(Duration::from_secs(12), get())
            .await
            .unwrap();
        let query = {
            let entries = dns.entries.lock().unwrap();
            assert_eq!(entries.len(), 1);
            entries.values().next().unwrap().clone()
        };
        {
            let mut state = query.cache.lock().unwrap();
            assert!(matches!(*state, Cache::Answer { .. }));
            *state = Cache::Failed {
                expires: Instant::now() + Duration::from_secs(60),
                previous: state.last_key().cloned(),
            };
        }
        let mut probe = meta.clone();
        probe.internal = true;
        assert!(proxy.dial_tcp(&probe).await.is_err());
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(10), get())
                .await
                .unwrap();
        }
        proxy.reset_sessions();
        assert!(proxy.dial_tcp(&meta).await.is_err());
    }

    #[test]
    fn overlap_is_only_for_direct_named_peers_on_a_dedicated_doh_pool() {
        let make = || {
            Arc::new(DnsClient::doh(
                "192.0.2.2:443".parse().unwrap(),
                "example.test",
                "/dns-query",
            ))
        };
        let resolver = Arc::new(Resolver::from_clients(vec![make()], false));
        let servers = ["https://192.0.2.2/dns-query".to_owned()];
        let dns = EchDns::for_engine(resolver.clone(), &servers, true).unwrap();
        assert!(dns.can_overlap_peer("peer.example", true));
        for literal in ["192.0.2.2", "2001:db8::1", "[2001:db8::2]"] {
            assert!(!dns.can_overlap_peer(literal, true));
        }
        assert!(!dns.can_overlap_peer("peer.example", false));
        for other in [
            EchDns::new(resolver.clone(), &servers).unwrap(),
            EchDns::for_engine(resolver.clone(), &[], true).unwrap(),
            EchDns::for_engine(resolver, &["https://192.0.2.2/dns-query#via".into()], true)
                .unwrap(),
            EchDns::for_engine(
                Arc::new(Resolver::from_clients(vec![make(), make()], false)),
                &[servers[0].clone(), "192.0.2.1".into()],
                true,
            )
            .unwrap(),
        ] {
            assert!(!other.can_overlap_peer("peer.example", true));
        }
    }

    #[tokio::test]
    async fn first_dial_overlaps_peer_and_ech_with_one_address_query() {
        // A loopback test resolver lets us observe DNS packet order. The
        // real constructor only enables this for an all-DoH bootstrap pool.
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Arc::new(Resolver::from_clients(
            vec![Arc::new(DnsClient::udp(socket.local_addr().unwrap()))],
            false,
        ));
        let dns = EchDns {
            entries: Default::default(),
            clients: Vec::new(),
            peer_resolver: Some(resolver.clone()),
            independent_bootstrap: false,
        };
        let q = new_query();
        let (send, recv) = tokio::sync::oneshot::channel();
        let host = "peer.example";
        let dial = async {
            q.resolve_with(|| async { recv.await.unwrap() })
                .await
                .unwrap();
            resolver
                .resolve_ips_for_proxy_server(host)
                .await
                .unwrap()
                .unwrap()
        };
        let work = q.overlap_peer(&dns, host, dial);
        let serve = async {
            let mut buf = [0u8; 512];
            let (n, src) = socket.recv_from(&mut buf).await.unwrap();
            let msg = Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(msg.queries[0].query_type(), RecordType::A);
            assert_eq!(msg.queries[0].name().to_ascii(), "peer.example.");
            // Only release ECH after the peer query reached the resolver.
            send.send(Some((Arc::from(fixture()), Duration::from_secs(45))))
                .unwrap();
            tokio::task::yield_now().await;
            let mut wire = buf[..n].to_vec();
            wire[2..4].copy_from_slice(&[0x81, 0x80]);
            wire[6..8].copy_from_slice(&[0, 1]);
            wire.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 77]);
            socket.send_to(&wire, src).await.unwrap();
        };
        let (ips, ()) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(work, serve) })
                .await
                .unwrap();
        assert_eq!(ips, ["192.0.2.77".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(
            resolver
                .resolve_ips_for_proxy_server(host)
                .await
                .unwrap()
                .unwrap(),
            ips
        );
        assert!(
            matches!(socket.try_recv(&mut [0;512]),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn h3_nodes_share_the_validated_ech_answer() {
        use meow_proxy::xhttp_h3::{XhttpH3Config, XhttpH3Layer};
        let config = || XhttpH3Config {
            xhttp: Default::default(),
            host: "192.0.2.1".into(),
            port: 443,
            server_name: "inner.example".into(),
            skip_cert_verify: false,
            additional_roots: vec![],
            dialer: None,
        };
        let bytes: Arc<[u8]> = Arc::from(fixture());
        let a = XhttpH3Layer::new_with_shared_ech(config(), Some(bytes.clone())).unwrap();
        let b = XhttpH3Layer::new_with_shared_ech(config(), Some(bytes.clone())).unwrap();
        assert_eq!(Arc::strong_count(&bytes), 3);
        drop((a, b));
        assert_eq!(Arc::strong_count(&bytes), 1);
        assert!(XhttpH3Layer::new_with_shared_ech(config(), Some(Arc::from([0, 0]))).is_err());
        let mut ip = config();
        ip.server_name = ip.host.clone();
        assert!(XhttpH3Layer::new_with_shared_ech(ip, Some(bytes)).is_err());
    }

    #[tokio::test]
    async fn preparation_failure_is_not_a_negative_cache_entry() {
        let query = new_query();
        assert!(query.request(false, || async { None }).await.is_err());
        let fetched = query
            .resolve_with(|| async { Some((Arc::from(fixture()), Duration::from_secs(30))) })
            .await
            .unwrap();
        assert_eq!(&*fetched, fixture());
        let resolver = Arc::new(Resolver::from_clients(vec![], false));
        assert!(
            query
                .prepare(&EchDns::new(resolver, &[]).unwrap())
                .is_none()
        );
    }

    #[tokio::test]
    async fn concurrent_first_dials_recover_from_one_failed_speculative_query() {
        use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Arc::new(Resolver::from_clients(
            vec![Arc::new(DnsClient::udp(socket.local_addr().unwrap()))],
            false,
        ));
        let dns = EchDns::new(resolver, &[]).unwrap();
        let query = dns.query("name.example").unwrap();
        let mut warm = query.prepare(&dns).unwrap();
        assert!(futures::poll!(&mut warm).is_pending());
        let mut callers: Vec<_> = (0..16).map(|_| Box::pin(query.resolve(&dns))).collect();
        for caller in &mut callers {
            assert!(futures::poll!(caller).is_pending());
        }
        let server = async {
            let mut buf = [0; 2048];
            for attempt in 0..2 {
                let (n, addr) = socket.recv_from(&mut buf).await.unwrap();
                let req = Message::from_bytes(&buf[..n]).unwrap();
                assert_eq!(req.queries[0].query_type(), RecordType::HTTPS);
                assert_eq!(req.queries[0].name(), &query.name);
                let mut reply = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                reply.add_query(req.queries[0].clone());
                if attempt == 0 {
                    reply.metadata.response_code = ResponseCode::ServFail;
                } else {
                    reply.add_answer(record(query.name.clone(), 1, fixture()));
                }
                socket
                    .send_to(&reply.to_bytes().unwrap(), addr)
                    .await
                    .unwrap();
            }
        };
        let ((), (), results) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(server, warm, futures::future::join_all(callers))
        })
        .await
        .unwrap();
        let saved = query.resolve(&dns).await.unwrap();
        assert_eq!(saved.as_ref(), fixture());
        for answer in results {
            assert!(Arc::ptr_eq(&answer.unwrap(), &saved));
        }
        assert!(
            matches!(socket.try_recv(&mut [0;512]),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        );
    }

    #[tokio::test]
    async fn failed_foreground_lookup_is_not_retried_or_downgraded() {
        let query = new_query();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut input = Some(rx);
        let mut warm = Box::pin(query.request(false, || {
            let rx = input.take().expect("preparation must not restart");
            async move { rx.await.unwrap() }
        }));
        assert!(futures::poll!(&mut warm).is_pending());
        let mut first = Box::pin(query.resolve_with(|| async { None }));
        assert!(futures::poll!(&mut first).is_pending());
        tx.send(None).unwrap();
        assert!(warm.await.is_err());
        assert!(first.await.is_err());
        assert!(
            query
                .resolve_with(|| async { panic!("foreground negative cache lost") })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn ech_cancelled_leader_keeps_lookup_for_other_waiters() {
        let query = new_query();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let mut leader = Box::pin(query.resolve_with(|| async move { receiver.await.unwrap() }));
        assert!(futures::poll!(&mut leader).is_pending());
        let resolver = Arc::new(Resolver::from_clients(vec![], false));
        assert!(
            query
                .prepare(&EchDns::new(resolver, &[]).unwrap())
                .is_none()
        );
        let mut follower =
            Box::pin(query.resolve_with(|| async { panic!("duplicate DoH request") }));
        assert!(futures::poll!(&mut follower).is_pending());
        drop(leader);
        let bytes: Arc<[u8]> = Arc::from(fixture());
        sender
            .send(Some((bytes.clone(), Duration::from_secs(30))))
            .unwrap();
        assert!(Arc::ptr_eq(&bytes, &follower.await.unwrap()));
        let cached = query
            .resolve_with(|| async { panic!("missed completed answer") })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&bytes, &cached));
    }

    #[tokio::test]
    async fn ech_last_cancellation_releases_query_without_caching_a_failure() {
        let query = new_query();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let mut caller = Box::pin(query.resolve_with(|| async move { receiver.await.unwrap() }));
        assert!(futures::poll!(&mut caller).is_pending());
        drop(caller);
        assert!(sender.is_closed());
        let fresh = query.resolve_with(|| async { Some((Arc::from(fixture()), Duration::ZERO)) });
        assert_eq!(fresh.await.unwrap().as_ref(), fixture());
        // TTL zero must not be served again, and failure cannot return stale keys.
        assert!(query.resolve_with(|| async { None }).await.is_err());
        assert!(
            query
                .resolve_with(|| async { panic!("negative cache") })
                .await
                .is_err()
        );
    }
}
