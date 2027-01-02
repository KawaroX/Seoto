use super::{
    Spec,
    bootstrap::Candidates,
    cache,
    conditional::{self, Validator},
    routed,
};
use crate::dns::Dns;
use anyhow::{Context, Result, anyhow, bail, ensure};
use meow_dns::Resolver;
use reqwest::{
    Client, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{self, HeaderValue},
    redirect::Policy,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc};
use std::{
    path::Path,
    time::{Duration, Instant, SystemTime},
};

const MAX_BODY: u64 = 64 * 1024 * 1024;
const MAX_INTERVAL: u64 = 10 * 366 * 24 * 3600;

pub(super) enum Payload {
    Inline(Vec<Value>),
    Bytes(Vec<u8>),
}

pub(super) struct Input {
    pub payload: Payload,
    pub updated: SystemTime,
    pub pending: Option<cache::Pending>,
    pub usage: Option<Value>,
    pub next: Option<Instant>,
    pub validator: Option<Box<Validator>>,
}

// Keep provider bootstrap independent of the routing generation under
// construction. The physical resolver uses protected sockets under TUN,
// including when DNS is disabled and the system pool must be consulted.
struct Bootstrap(Arc<Resolver>);

impl Resolve for Bootstrap {
    fn resolve(&self, name: Name) -> Resolving {
        let dns = self.0.clone();
        Box::pin(async move {
            let ips = dns
                .resolve_ips_for_proxy_server(name.as_str())
                .await?
                .ok_or_else(|| std::io::Error::other("no address for provider host"))?;
            let iter = ips.into_iter().map(|ip| SocketAddr::new(ip, 0));
            Ok(Box::new(iter) as Addrs)
        })
    }
}

#[derive(Default)]
struct Http {
    resolver: Option<Arc<Resolver>>,
    client: Option<(Option<Arc<str>>, Client)>,
}

impl Http {
    async fn resolver(&mut self, dns: &Dns) -> Result<Arc<Resolver>> {
        if self.resolver.is_none() {
            self.resolver = Some(
                dns.bootstrap(false)
                    .await
                    .map_err(|_| anyhow!("cannot initialize provider DNS"))?,
            );
        }
        Ok(self.resolver.as_ref().unwrap().clone())
    }

    async fn client(&mut self, dns: &Dns, url: &Url) -> Result<&Client> {
        let resolver = self.resolver(dns).await?;
        // Re-read the live binding after every redirect. Explicit loopback
        // targets stay reachable, but an arbitrary host never gets to opt
        // out of binding by returning a loopback address in a DNS reply.
        let host = url.host_str().context("missing provider host")?;
        let local = host.eq_ignore_ascii_case("localhost")
            || meow_common::metadata_ip_literal(host)
                .is_some_and(|ip| ip.to_canonical().is_loopback());
        let iface = if local {
            None
        } else {
            // Match the dialer: a client-managed tunnel supplies the global
            // interface, while native auto-routing installs an owner binding.
            meow_common::global_interface_name().or_else(meow_common::outbound_interface)
        };
        if self.client.as_ref().is_none_or(|(prev, _)| prev != &iface) {
            let builder = Client::builder()
                .no_proxy()
                .redirect(Policy::none())
                .referer(false)
                .dns_resolver(Bootstrap(resolver))
                .resolve("localhost", SocketAddr::from(([127, 0, 0, 1], 0)))
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(30));
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let builder = match &iface {
                Some(name) => builder.interface(name),
                None => builder,
            };
            let client = builder
                .build()
                .map_err(|_| anyhow!("provider HTTP client unavailable"))?;
            self.client = Some((iface, client));
        }
        Ok(&self.client.as_ref().unwrap().1)
    }
}

pub(super) struct Fetcher<'a> {
    root: &'a Path,
    offline: bool,
    cache: Option<cache::Cache>,
    dns: &'a Dns,
    http: Http,
    agent: HeaderValue,
    etag: bool,
}

impl<'a> Fetcher<'a> {
    pub fn new(
        root: &'a Path,
        offline: bool,
        dns: &'a Dns,
        agent: Option<&str>,
        etag: bool,
    ) -> Result<Self> {
        let agent = HeaderValue::from_str(agent.unwrap_or("clash.meta/Seoto"))
            .map_err(|_| anyhow!("invalid global-ua"))?;
        Ok(Self {
            root,
            offline,
            cache: None,
            dns,
            http: Http::default(),
            agent,
            etag,
        })
    }

    pub async fn read(
        &mut self,
        kind: &str,
        name: &str,
        spec: &mut Spec,
        force: bool,
        candidates: &Candidates<'_>,
    ) -> Result<Option<Input>> {
        let now = SystemTime::now();
        let mut input = Input {
            payload: Payload::Inline(Vec::new()),
            updated: now,
            pending: None,
            usage: None,
            next: None,
            validator: None,
        };
        if spec.vehicle == "inline" {
            input.payload = Payload::Inline(spec.payload.take().context("missing inline payload")?);
            return Ok(Some(input));
        }
        ensure!(spec.interval <= MAX_INTERVAL, "invalid provider interval");
        let interval = Duration::from_secs(spec.interval);
        let limit = spec
            .size_limit_bytes
            .filter(|n| *n > 0)
            .unwrap_or(MAX_BODY)
            .min(MAX_BODY);
        if self.cache.is_none() {
            self.cache = Some(cache::Cache::new(self.root)?);
        }
        let cache = self.cache.as_ref().unwrap();
        let path = spec
            .path
            .as_deref()
            .filter(|v| !v.is_empty())
            .map(Path::new)
            .map(|path| path.strip_prefix(self.root).unwrap_or(path));
        if spec.vehicle == "file" {
            let (bytes, at) = cache
                .read(path.context("file provider lacks path")?, limit)?
                .context("provider file is missing")?;
            input.payload = Payload::Bytes(bytes);
            input.updated = at;
            if !interval.is_zero() {
                input.next = Some(Instant::now() + interval);
            }
            return Ok(Some(input));
        }
        ensure!(spec.vehicle == "http", "unsupported provider type");
        let url = spec.url.as_deref().context("HTTP provider lacks URL")?;
        let mut hash = Sha256::new();
        for field in [kind, name, url, spec.path.as_deref().unwrap_or("")] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        for (k, values) in &spec.header {
            hash.update((k.len() as u64).to_be_bytes());
            hash.update(k.as_bytes());
            hash.update((values.values().len() as u64).to_be_bytes());
            for val in values.values() {
                hash.update((val.len() as u64).to_be_bytes());
                hash.update(val.as_bytes());
            }
        }
        if self.agent != "clash.meta/Seoto"
            && !spec
                .header
                .keys()
                .any(|name| name.eq_ignore_ascii_case("user-agent"))
        {
            hash.update(b"\0global-ua\0");
            hash.update(self.agent.as_bytes());
        }
        let key = format!("{:x}", hash.finalize());
        let mut cached = cache.read_cached(&key, limit)?;
        if self.etag
            && let Some((bytes, checked)) = &mut cached
            && let Some(previous) = candidates
                .old
                .and_then(|engine| engine.providers.entries(kind))
                .and_then(|m| m.get(name))
            && let Some(validator) = &previous.validator
            && validator.matches(&key, bytes)
        {
            *checked = validator.checked;
            input.validator = Some(validator.clone());
            input.usage = previous.metadata.get("subscriptionInfo").cloned();
        }
        // Existing Clash caches are a read-only source for first launch.
        if cached.is_none()
            && let Some(path) = path
        {
            cached = cache.read(path, limit)?;
        }
        let age = cached
            .as_ref()
            .and_then(|(_, at)| now.duration_since(*at).ok())
            .unwrap_or_default();
        let due = force || cached.is_none() || (!interval.is_zero() && age >= interval);
        if !self.offline && due {
            let plan = if let Some(target) = spec.proxy.as_deref().filter(|p| *p != "DIRECT") {
                let Some(plan) = candidates.plan(target)? else {
                    return Ok(None);
                };
                Some(plan)
            } else {
                None
            };
            let fetch = tokio::time::timeout(Duration::from_secs(40), async {
                let route = if let Some(plan) = plan {
                    let name = plan.name.clone();
                    let resolver = self.http.resolver(self.dns).await?;
                    let graph = plan
                        .build(resolver, self.dns, candidates.fingerprint)
                        .await?;
                    Some((graph, name))
                } else {
                    None
                };
                // Keep the registry alive for every hop and redirect. Named
                // dialers deliberately hold only weak references to the registry.
                let proxy = route.as_ref().map(|(graph, name)| &graph.map[name]);
                let headers = RequestDefaults {
                    agent: &self.agent,
                    validator: input.validator.as_deref(),
                };
                download(&mut self.http, self.dns, url, spec, limit, proxy, headers).await
            })
            .await
            .map_err(|_| anyhow!("provider download timeout"))
            .and_then(|v| v);
            match fetch {
                Ok(reply) => {
                    match reply {
                        Download::Body(bytes, usage, etag) => {
                            input.pending = Some(cache.stage(&key, &bytes)?);
                            input.validator = etag
                                .filter(|_| self.etag)
                                .map(|tag| Box::new(Validator::new(&key, &bytes, tag)));
                            input.payload = Payload::Bytes(bytes);
                            input.usage = usage;
                        }
                        Download::Unchanged(usage) => {
                            let v = input
                                .validator
                                .as_mut()
                                .context("provider has no validator")?;
                            v.checked = SystemTime::now();
                            input.payload =
                                Payload::Bytes(cached.take().context("missing provider cache")?.0);
                            if usage.is_some() {
                                input.usage = usage;
                            }
                        }
                    }
                    input.updated = SystemTime::now();
                    if !interval.is_zero() {
                        input.next = Some(Instant::now() + interval);
                    }
                    return Ok(Some(input));
                }
                Err(e) if force || cached.is_none() => return Err(e),
                Err(_) => {
                    // Keep the last good cache during a transient outage. Do
                    // not immediately retry an already expired timestamp.
                    input.next = Some(
                        Instant::now()
                            + interval
                                .min(Duration::from_secs(300))
                                .max(Duration::from_secs(30)),
                    );
                }
            }
        }
        let (bytes, at) = cached.context("provider has no local cache for offline validation")?;
        input.payload = Payload::Bytes(bytes);
        input.updated = at;
        if input.next.is_none() && !interval.is_zero() {
            input.next = Some(Instant::now() + interval.saturating_sub(age));
        }
        Ok(Some(input))
    }
}

pub(super) enum Step {
    Redirect(Url),
    Complete(Download),
}

pub(super) enum Download {
    Body(Vec<u8>, Option<Value>, Option<HeaderValue>),
    Unchanged(Option<Value>),
}

struct RequestDefaults<'a> {
    agent: &'a HeaderValue,
    validator: Option<&'a Validator>,
}

async fn download(
    http: &mut Http,
    dns: &Dns,
    url: &str,
    spec: &Spec,
    limit: u64,
    proxy: Option<&Arc<dyn meow_common::Proxy>>,
    defaults: RequestDefaults<'_>,
) -> Result<Download> {
    let mut url = Url::parse(url).map_err(|_| anyhow!("invalid provider URL"))?;
    let mut include_headers = true;
    for hop in 0..6 {
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none(),
            "invalid provider URL"
        );
        let mut headers = reqwest::header::HeaderMap::new();
        if include_headers {
            for (key, values) in &spec.header {
                ensure!(
                    !matches!(
                        key.to_ascii_lowercase().as_str(),
                        "host"
                            | "content-length"
                            | "transfer-encoding"
                            | "connection"
                            | "proxy-authorization"
                            | "proxy-connection"
                            | "upgrade"
                            | "trailer"
                            | "te"
                    ),
                    "unsupported provider header"
                );
                let name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
                    .map_err(|_| anyhow!("invalid provider header name"))?;
                for val in values.values() {
                    let value = reqwest::header::HeaderValue::from_str(val)
                        .map_err(|_| anyhow!("invalid provider header value"))?;
                    headers
                        .try_append(name.clone(), value)
                        .map_err(|_| anyhow!("too many provider headers"))?;
                }
            }
        }
        headers
            .entry(header::USER_AGENT)
            .or_insert_with(|| defaults.agent.clone());
        // Do not forward or record validators for a redirected resource,
        // even on the same host. Its representation belongs to another URL.
        let conditional = hop == 0
            && defaults.validator.is_some()
            && !headers.contains_key(header::IF_NONE_MATCH)
            && !headers.contains_key(header::IF_MODIFIED_SINCE);
        if conditional && let Some(v) = defaults.validator {
            headers.insert(header::IF_NONE_MATCH, v.tag.clone());
        }
        let step = match proxy {
            Some(proxy) => tokio::time::timeout(
                Duration::from_secs(30),
                routed::get(proxy, &url, headers, limit),
            )
            .await
            .map_err(|_| anyhow!("provider request timed out"))??,
            None => {
                let reply = http
                    .client(dns, &url)
                    .await?
                    .get(url.clone())
                    .headers(headers)
                    .send()
                    .await
                    .map_err(|_| anyhow!("provider request failed"))?;
                response(reply, &url, limit).await?
            }
        };
        match step {
            Step::Redirect(to) => {
                include_headers &= url.origin() == to.origin();
                url = to;
            }
            Step::Complete(Download::Unchanged(usage)) => {
                ensure!(conditional, "unexpected 304 from provider");
                return Ok(Download::Unchanged(usage));
            }
            Step::Complete(Download::Body(bytes, usage, tag)) => {
                return Ok(Download::Body(bytes, usage, tag.filter(|_| hop == 0)));
            }
        }
    }
    bail!("too many provider redirects")
}

pub(super) async fn response(
    mut response: reqwest::Response,
    url: &Url,
    limit: u64,
) -> Result<Step> {
    let usage = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|val| val.to_str().ok())
        .and_then(userinfo);
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(Step::Complete(Download::Unchanged(usage)));
    }
    if response.status().is_redirection() {
        let to = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| url.join(loc).ok())
            .context("invalid provider redirect")?;
        ensure!(
            url.scheme() != "https" || to.scheme() == "https",
            "insecure provider redirect"
        );
        return Ok(Step::Redirect(to));
    }
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "provider returned HTTP error"
    );
    let tag = conditional::tag(response.headers());
    let size = response.content_length().unwrap_or(0);
    ensure!(size <= limit, "provider body too large");
    let mut out = Vec::with_capacity(size.min(1 << 20) as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("cannot read provider body"))?
    {
        ensure!(
            chunk.len() <= limit as usize - out.len(),
            "provider body too large"
        );
        out.extend_from_slice(&chunk);
    }
    ensure!(!out.is_empty(), "empty provider response");
    Ok(Step::Complete(Download::Body(out, usage, tag)))
}

fn userinfo(text: &str) -> Option<Value> {
    let mut result = json!({"Upload":0,"Download":0,"Total":0,"Expire":0});
    let mut any = false;
    for entry in text.split(';') {
        let Some((key, value)) = entry.split_once('=') else {
            continue;
        };
        let Ok(n) = value.trim().parse::<u64>() else {
            continue;
        };
        let key = match key.trim().to_ascii_lowercase().as_str() {
            "upload" => "Upload",
            "download" => "Download",
            "total" => "Total",
            "expire" => "Expire",
            _ => continue,
        };
        result[key] = json!(n);
        any = true;
    }
    any.then_some(result)
}
