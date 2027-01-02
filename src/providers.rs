//! Expand provider data into a candidate routing generation. No mutable provider
//! slots remain in the lookup path. Downloaded bytes are published separately,
//! after the complete candidate (including its transports) has been validated.
mod bootstrap;
#[cfg_attr(windows, path = "providers/windows_cache.rs")]
mod cache;
mod checks;
mod conditional;
mod links;
mod routed;
mod rulesets;
mod source;
mod subscription;

use crate::{
    engine::Profile,
    rules::{Rules, Sets, SiteIndex},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use fancy_regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use smol_str::SmolStr;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) fn read_local(root: &Path, relative: &Path, limit: u64) -> Result<Vec<u8>> {
    cache::Cache::new(root)?
        .read(relative, limit)?
        .map(|v| v.0)
        .context("missing local file")
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Sources {
    #[serde(rename = "use")]
    providers: Vec<String>,
    include_all: bool,
    include_all_proxies: bool,
    include_all_providers: bool,
    filter: Option<String>,
    exclude_filter: Option<String>,
    exclude_type: Option<Strings>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Strings {
    One(String),
    Many(Vec<String>),
}

impl Strings {
    fn values(&self) -> &[String] {
        match self {
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(v) => v,
        }
    }
}

struct Filter {
    include: Option<Regex>,
    exclude: Option<Regex>,
    types: Vec<String>,
}

fn pattern(s: Option<&str>) -> Result<Option<Regex>> {
    s.filter(|s| !s.is_empty())
        .map(|s| {
            ensure!(s.len() <= 8192, "filter too long");
            Regex::new(s).map_err(|_| anyhow!("invalid provider filter"))
        })
        .transpose()
}

impl Filter {
    fn new(src: &Sources) -> Result<Self> {
        let types = src
            .exclude_type
            .iter()
            .flat_map(Strings::values)
            .flat_map(|v| v.split('|'))
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        Ok(Self {
            include: pattern(src.filter.as_deref())?,
            exclude: pattern(src.exclude_filter.as_deref())?,
            types,
        })
    }
    fn accepts(&self, name: &str, kind: &str) -> Result<bool> {
        let matches = |re: &Regex| {
            re.is_match(name)
                .map_err(|_| anyhow!("provider filter failed"))
        };
        if let Some(include) = &self.include {
            if !matches(include)? {
                return Ok(false);
            }
        }
        if let Some(exclude) = &self.exclude {
            if matches(exclude)? {
                return Ok(false);
            }
        }
        Ok(!self.types.iter().any(|t| {
            t.eq_ignore_ascii_case(kind)
                || matches!(
                    (t.as_str(), kind),
                    ("shadowsocks", "ss") | ("hysteria2", "hy2") | ("hy2", "hysteria2")
                )
        }))
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Spec {
    #[serde(rename = "type")]
    vehicle: String,
    url: Option<String>,
    path: Option<String>,
    interval: u64,
    #[serde(alias = "size-limit")]
    size_limit_bytes: Option<u64>,
    proxy: Option<String>,
    header: BTreeMap<String, Strings>,
    payload: Option<Vec<Value>>,
    behavior: Option<String>,
    format: Option<String>,
    health_check: Option<Health>,
    dialer_proxy: Option<String>,
    #[serde(rename = "override")]
    overrides: BTreeMap<String, Value>,
    #[serde(flatten)]
    filter: Sources,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Health {
    enable: bool,
    url: String,
    expected_status: Option<Value>,
    interval: Option<u64>,
    timeout: Option<u64>,
    lazy: Option<bool>,
}

struct Entry {
    metadata: Value,
    members: Box<[SmolStr]>,
    validator: Option<Box<conditional::Validator>>,
}

#[derive(Default)]
pub struct Catalog {
    pub(crate) sub_rules: HashMap<String, Arc<Rules>>,
    proxies: BTreeMap<String, Entry>,
    rules: BTreeMap<String, Entry>,
    owners: HashMap<SmolStr, SmolStr>,
    next: Option<Instant>,
    checks: checks::Checks,
    pending: Mutex<Vec<cache::Pending>>,
}

impl Catalog {
    pub fn is_empty(&self) -> bool {
        self.proxies.is_empty() && self.rules.is_empty()
    }
    fn entries(&self, kind: &str) -> Option<&BTreeMap<String, Entry>> {
        match kind {
            "rules" => Some(&self.rules),
            "proxies" => Some(&self.proxies),
            _ => None,
        }
    }
    pub fn contains(&self, kind: &str, name: &str) -> bool {
        self.entries(kind).is_some_and(|m| m.contains_key(name))
    }
    pub fn get(&self, kind: &str, name: &str) -> Option<Value> {
        Some(self.entries(kind)?.get(name)?.metadata.clone())
    }
    pub fn list(&self, kind: &str) -> Value {
        let entries = self
            .entries(kind)
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.metadata.clone()))
            .collect();
        Value::Object(entries)
    }
    pub fn members(&self, name: &str) -> Option<&[SmolStr]> {
        Some(&self.proxies.get(name)?.members)
    }
    pub fn provider_for_proxy(&self, name: &str) -> Option<&str> {
        self.owners.get(name).map(SmolStr::as_str)
    }
    pub fn next_refresh(&self) -> Option<Duration> {
        self.next
            .map(|at| at.saturating_duration_since(Instant::now()))
    }
    pub fn commit(&self) -> Result<()> {
        for pending in self.pending.lock().unwrap().drain(..) {
            pending.commit()?;
        }
        Ok(())
    }
}

fn timestamp(when: SystemTime) -> String {
    let Ok(t) = when.duration_since(SystemTime::UNIX_EPOCH) else {
        return String::new();
    };
    OffsetDateTime::from_unix_timestamp(t.as_secs() as i64)
        .ok()
        .and_then(|v| v.format(&Rfc3339).ok())
        .unwrap_or_default()
}

fn expand_groups(
    groups: &mut [crate::proxies::Group],
    nodes: &[Value],
    catalog: &Catalog,
    static_count: usize,
) -> Result<()> {
    if groups.is_empty() {
        return Ok(());
    }
    let mut kind_by_name = HashMap::new();
    for g in groups {
        let src = std::mem::take(&mut g.sources);
        let all_static = src.include_all_proxies || src.include_all;
        let all_sources = src.include_all_providers || src.include_all;
        if !all_static && !all_sources && src.providers.is_empty() {
            continue;
        }
        let filter = Filter::new(&src)?;
        let mut members = std::mem::take(&mut g.proxies);
        let mut seen: HashSet<SmolStr> = members.iter().cloned().collect();
        if all_static {
            for node in &nodes[..static_count] {
                let name = node["name"].as_str().context("missing proxy name")?;
                let kind = node["type"].as_str().context("missing proxy type")?;
                if !seen.contains(name) && filter.accepts(name, kind)? {
                    members.push(name.into());
                    seen.insert(name.into());
                }
            }
        }
        if src.exclude_type.is_some() && kind_by_name.is_empty() {
            for node in &nodes[static_count..] {
                if let (Some(name), Some(kind)) = (node["name"].as_str(), node["type"].as_str()) {
                    kind_by_name.insert(name, kind);
                }
            }
        }
        let sources: Vec<_> = if all_sources {
            catalog.proxies.keys().collect()
        } else {
            src.providers.iter().collect()
        };
        for source in sources {
            let names = catalog
                .members(source)
                .context("unknown proxy provider in group")?;
            for name in names {
                if !seen.contains(name)
                    && filter
                        .accepts(name, kind_by_name.get(name.as_str()).copied().unwrap_or(""))?
                {
                    members.push(name.clone());
                    seen.insert(name.clone());
                }
            }
        }
        g.proxies = members;
    }
    Ok(())
}

#[cfg(test)]
async fn load(
    p: &mut Profile,
    root: &Path,
    offline: bool,
    force: Option<(&str, &str)>,
) -> Result<(Catalog, Rules)> {
    let mut sites = SiteIndex::configured(root, p.geodata_loader, p.geosite_matcher);
    load_for(p, root, offline, force, None, &mut sites).await
}

pub async fn load_for(
    p: &mut Profile,
    root: &Path,
    offline: bool,
    force: Option<(&str, &str)>,
    old: Option<&crate::Engine>,
    sites: &mut SiteIndex<'_>,
) -> Result<(Catalog, Rules)> {
    let mut catalog = Catalog::default();
    let mut sets = Sets::new();
    let mut policy_keys = BTreeMap::new();
    let static_count = p.proxies.len();
    let mut routes = HashSet::new();
    p.dns.ipv6.get_or_insert(p.ipv6.unwrap_or(false));
    let dns_providers = p.dns.policy_providers();
    let mut fetcher = source::Fetcher::new(
        root,
        offline,
        &p.dns,
        p.global_ua.as_deref(),
        p.etag_support != Some(false),
    )?;
    for (kind, definitions) in [
        ("proxies", p.proxy_providers.take()),
        ("rules", p.rule_providers.take()),
    ] {
        let Some(Value::Object(definitions)) = definitions else {
            ensure!(definitions.is_none(), "invalid provider mapping");
            continue;
        };
        let mut pending = VecDeque::new();
        for (idx, (name, raw)) in definitions.into_iter().enumerate() {
            ensure!(!name.trim().is_empty(), "empty provider name");
            let spec: Spec = serde_json::from_value(raw)
                .map_err(|_| anyhow!("invalid {kind} provider #{}", idx + 1))?;
            if let Some(target) = &spec.proxy {
                ensure!(!target.trim().is_empty(), "blank provider download proxy");
                if target != "DIRECT" {
                    ensure!(
                        spec.vehicle == "http",
                        "only HTTP providers support a download proxy"
                    );
                    routes.insert(SmolStr::new(target));
                }
            }
            pending.push_back((idx, name, spec));
        }
        let mut deferred = 0;
        while let Some((idx, name, mut spec)) = pending.pop_front() {
            let force_this = force == Some((kind, name.as_str()));
            let candidates = bootstrap::Candidates {
                nodes: &p.proxies,
                groups: &p.proxy_groups,
                catalog: &catalog,
                static_count,
                fingerprint: p.global_client_fingerprint.as_deref(),
                old,
            };
            let Some(mut input) = fetcher
                .read(kind, &name, &mut spec, force_this, &candidates)
                .await
                .with_context(|| format!("failed to load {kind} provider #{}", idx + 1))?
            else {
                // Only an unavailable dependency is deferred. Never repeat
                // a network request or turn an unknown route into DIRECT.
                pending.push_back((idx, name, spec));
                deferred += 1;
                ensure!(
                    deferred < pending.len(),
                    "unknown or cyclic download proxy dependency for {kind} provider #{}",
                    idx + 1
                );
                continue;
            };
            deferred = 0;
            let vehicle = match spec.vehicle.as_str() {
                "file" => "File",
                "http" => "HTTP",
                "inline" => "Inline",
                _ => bail!("unsupported provider type"),
            };
            let mut metadata =
                json!({"name":name,"vehicleType":vehicle,"updatedAt":timestamp(input.updated)});
            if kind == "proxies" {
                let nodes = subscription::parse(&spec, input.payload)?;
                let mut members = Vec::with_capacity(nodes.len());
                for node in nodes {
                    let id = SmolStr::new(
                        node["name"]
                            .as_str()
                            .context("missing provider node name")?,
                    );
                    ensure!(
                        catalog
                            .owners
                            .insert(id.clone(), SmolStr::new(&name))
                            .is_none(),
                        "duplicate provider node name, add override.additional-prefix"
                    );
                    members.push(id);
                    p.proxies.push(node);
                }
                let health = spec.health_check.unwrap_or_default();
                let status = match health.expected_status {
                    Some(Value::String(s)) => s,
                    Some(Value::Number(n)) => n.to_string(),
                    None | Some(Value::Null) => String::new(),
                    _ => bail!("invalid expected-status"),
                };
                if health.enable {
                    catalog.checks.register(
                        &name,
                        &health.url,
                        &status,
                        health.interval,
                        health.timeout,
                        health.lazy,
                    )?;
                }
                metadata["type"] = json!("Proxy");
                metadata["testUrl"] = json!(health.url);
                metadata["expectedStatus"] = json!(status);
                metadata["proxies"] = json!([]);
                if let Some(usage) = input.usage.take() {
                    metadata["subscriptionInfo"] = usage;
                }
                catalog.proxies.insert(
                    name,
                    Entry {
                        metadata,
                        validator: input.validator,
                        members: members.into(),
                    },
                );
            } else {
                // Only providers which can change the upstream for a DNS
                // answer participate in answer-cache validation. Hash the
                // already loaded content, never a path reopened after parse.
                if dns_providers.contains(name.as_str()) {
                    use sha2::{Digest, Sha256};
                    let mut digest = Sha256::new();
                    digest.update(serde_json::to_vec(&(&spec.behavior, &spec.format))?);
                    match &input.payload {
                        source::Payload::Bytes(bytes) => {
                            digest.update([0]);
                            digest.update(bytes);
                        }
                        source::Payload::Inline(items) => {
                            digest.update([1]);
                            for value in items {
                                let item =
                                    value.as_str().context("invalid inline DNS rule provider")?;
                                digest.update((item.len() as u64).to_le_bytes());
                                digest.update(item.as_bytes());
                            }
                        }
                    }
                    let key: [u8; 32] = digest.finalize().into();
                    policy_keys.insert(name.clone(), key);
                }
                let (behavior, format, set) = rulesets::parse(&spec, input.payload, sites)?;
                metadata["type"] = json!("Rule");
                metadata["behavior"] = json!(behavior);
                metadata["format"] = json!(format);
                metadata["ruleCount"] = json!(set.len);
                sets.insert(name.clone(), Arc::new(set));
                catalog.rules.insert(
                    name,
                    Entry {
                        metadata,
                        validator: input.validator,
                        members: Box::default(),
                    },
                );
            }
            if let Some(pending) = input.pending {
                catalog.pending.get_mut().unwrap().push(pending);
            }
            if let Some(at) = input.next {
                catalog.next = Some(catalog.next.map_or(at, |old| old.min(at)));
            }
        }
    }
    if let Some((kind, name)) = force {
        ensure!(catalog.contains(kind, name), "unknown provider");
    }
    drop(fetcher);
    drop(dns_providers);
    // A fresh cache must not mask an unknown route until the next refresh.
    for route in routes {
        ensure!(
            matches!(route.as_str(), "GLOBAL" | "REJECT" | "REJECT-DROP")
                || p.proxy_groups.iter().any(|g| g.name == route)
                || p.proxies
                    .iter()
                    .any(|n| n["name"].as_str() == Some(route.as_str())),
            "unknown provider download proxy"
        );
    }
    expand_groups(&mut p.proxy_groups, &p.proxies, &catalog, static_count)?;
    catalog.index_checks(p);
    let state = p
        .rule_state
        .take()
        .unwrap_or_else(|| crate::rules::RuleState::new(p.rules.len()));
    let (rules, sub_rules) = Rules::controlled(&p.rules, &p.sub_rules, &sets, sites, state)
        .map_err(anyhow::Error::msg)?;
    use sha2::Digest;
    p.dns.policy_key = if policy_keys.is_empty() {
        None
    } else {
        Some(sha2::Sha256::digest(serde_json::to_vec(&policy_keys)?).into())
    };
    p.dns.sets = sets;
    catalog.sub_rules = sub_rules;
    Ok((catalog, rules))
}

#[cfg(test)]
mod tests;
