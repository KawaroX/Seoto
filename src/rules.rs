//! Ordered routing. Indices store source positions, so the cheapest match
//! never overrides an earlier predicate or forces an unnecessary lookup.
use ipnet::IpNet;
use meow_common::{ConnType, RuleType};
use meow_trie::DomainTrie;
use serde::{Serialize, Serializer};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

mod state;
mod sub;
pub(crate) use state::State as RuleState;
type SubRules = HashMap<String, Arc<Rules>>;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Decision<'a> {
    Route(&'a str),
    Resolve,
    Process,
    PatternLimit,
    Miss,
}

#[derive(Clone, Copy, Default)]
pub struct Query<'a> {
    pub host: &'a str,
    pub ips: &'a [IpAddr],
    /// True only on resuming a Resolve request, even when DNS failed.
    /// Leave false when IPs were already available (such as literal IPs).
    pub resolved: bool,
    pub port: u16,
    pub udp: bool,
    /// None until a process lookup is attempted. Use Some("") for unknown.
    pub process: Option<&'a str>,
    pub process_path: &'a str,
    pub uid: Option<u32>,
    pub inbound: Option<ConnType>,
    pub inbound_name: &'a str,
    pub inbound_port: u16,
    pub inbound_user: &'a str,
    // Usually zero or one IP. A source-axis classical provider swaps both
    // tuples and may need the whole set of already visible destinations.
    pub src_ips: &'a [IpAddr],
    pub src_port: u16,
}

const NEVER: u32 = u32::MAX;

pub struct Rules {
    pub(crate) state: RuleState,
    // Dense identifier within this generation, used only when a SUB-RULE
    // calls this block. Main rules and classical providers have no caller.
    block_id: u32,
    names: Box<[Box<str>]>,
    actions: Box<[u32]>,
    // Source-order payload offsets share the domain arena. No second copy
    // of the subscription or per-rule JSON representation survives loading.
    ends: Box<[u32]>,
    kinds: Box<[RuleType]>,
    domains: Domains,
    keywords: Keywords,
    other: Box<[(u32, Step)]>,
}

// One shared byte arena and sorted offsets instead of a separate allocation
// for each name. An exact and a suffix rule may share a name but have
// different applicability to subdomains.
#[derive(Default)]
struct Domains {
    text: String,
    rows: Vec<DomainRow>,
}

struct DomainRow {
    start: u32,
    end: u32,
    exact: u32,
    suffix: u32,
}

impl DomainRow {
    fn key<'a>(&self, text: &'a str) -> &'a str {
        &text[self.start as usize..self.end as usize]
    }
}

impl Domains {
    fn push(&mut self, name: &str, suffix: bool, pos: u32) -> Result<(), String> {
        let start = self.text.len() as u32;
        self.text.push_str(name);
        let end = u32::try_from(self.text.len()).map_err(|_| "domain index too large")?;
        self.rows.push(DomainRow {
            start,
            end,
            exact: if suffix { NEVER } else { pos },
            suffix: if suffix { pos } else { NEVER },
        });
        Ok(())
    }

    fn finish(mut self) -> Self {
        let text = &self.text;
        self.rows
            .sort_unstable_by(|a, b| a.key(text).cmp(b.key(text)));
        self.rows.dedup_by(|row, keep| {
            if row.key(text) != keep.key(text) {
                return false;
            }
            keep.exact = keep.exact.min(row.exact);
            keep.suffix = keep.suffix.min(row.suffix);
            true
        });
        self.text.shrink_to_fit();
        self.rows.shrink_to_fit();
        self
    }

    fn find(&self, host: &str) -> u32 {
        let mut best = NEVER;
        let mut part = host;
        while !part.is_empty() {
            if let Ok(i) = self.rows.binary_search_by(|r| r.key(&self.text).cmp(part)) {
                let row = &self.rows[i];
                best = best.min(row.suffix);
                if part.len() == host.len() {
                    best = best.min(row.exact);
                }
            }
            let Some((_, rest)) = part.split_once('.') else {
                break;
            };
            part = rest;
        }
        best
    }
}

// Bucket keywords by their first byte. Inspect only the relevant bucket
// for each host byte. Byte comparisons also work with non-ASCII names.
#[derive(Default)]
struct Keywords {
    offsets: Box<[u32]>,
    words: Box<[(Box<str>, u32)]>,
}

impl Keywords {
    fn build(mut words: Vec<(Box<str>, u32)>) -> Self {
        if words.is_empty() {
            return Self::default();
        }
        words.sort_unstable_by_key(|(word, _)| word.as_bytes()[0]);
        let mut offsets = vec![0; 257];
        for (word, _) in &words {
            offsets[usize::from(word.as_bytes()[0]) + 1] += 1;
        }
        for i in 1..offsets.len() {
            offsets[i] += offsets[i - 1];
        }
        Self {
            words: words.into(),
            offsets: offsets.into(),
        }
    }

    fn find(&self, host: &str, mut best: u32) -> u32 {
        if self.words.is_empty() || best == 0 {
            return best;
        }
        let bytes = host.as_bytes();
        for (i, &byte) in bytes.iter().enumerate() {
            let b = byte as usize;
            for (word, pos) in &self.words[self.offsets[b] as usize..self.offsets[b + 1] as usize] {
                if *pos < best && bytes[i..].starts_with(word.as_bytes()) {
                    best = *pos;
                }
            }
        }
        best
    }
}

// Sweep inclusive networks into disjoint intervals. Even for overlapping
// CIDRs the active rule with the earliest source position wins. A range
// ending at the address family's maximum has no end event.
type Event<T> = (T, u32, bool);

fn ranges<T: Ord + Copy>(mut events: Vec<Event<T>>) -> Box<[(T, u32)]> {
    events.sort_unstable_by_key(|e| e.0);
    let mut live = BTreeSet::new();
    let mut output = Vec::new();
    let mut previous = NEVER;
    for same in events.chunk_by(|a, b| a.0 == b.0) {
        for &(_, pos, add) in same {
            if add {
                live.insert(pos);
            } else {
                live.remove(&pos);
            }
        }
        let current = live.first().copied().unwrap_or(NEVER);
        if current != previous {
            output.push((same[0].0, current));
            previous = current;
        }
    }
    output.into()
}

fn lookup<T: Ord + Copy>(points: &[(T, u32)], addr: T) -> u32 {
    let end = points.partition_point(|p| p.0 <= addr);
    if end == 0 { NEVER } else { points[end - 1].1 }
}

// Domain checks can be hoisted above an IP batch because they have no
// side effects. Keep a boundary where DNS could first become available,
// as well as before predicates whose outcomes depend on other metadata.
enum Step {
    // Only needed for disabled calls and rule sets whose display metadata
    // cannot be reconstructed from the shared payload and action arrays.
    Disabled(Option<Box<str>>, i64),
    Test(Predicate),
    Pass(Predicate),
    Call(Box<sub::Call>),
    Cidrs {
        axis: Axis,
        v4: Box<[(u32, u32)]>,
        v6: Box<[(u128, u32)]>,
    },
}

#[derive(Default)]
struct Batch {
    first: Option<u32>,
    axis: Axis,
    v4: Vec<Event<u32>>,
    v6: Vec<Event<u128>>,
}

impl Batch {
    fn push(&mut self, pos: u32, net: IpNet, axis: Axis) {
        if self.first.is_none() {
            self.first = Some(pos);
            self.axis = axis;
        }
        match net {
            IpNet::V4(net) => {
                self.v4.push((u32::from(net.network()), pos, true));
                if let Some(after) = u32::from(net.broadcast()).checked_add(1) {
                    self.v4.push((after, pos, false));
                }
            }
            IpNet::V6(net) => {
                self.v6.push((u128::from(net.network()), pos, true));
                if let Some(after) = u128::from(net.broadcast()).checked_add(1) {
                    self.v6.push((after, pos, false));
                }
            }
        }
    }

    fn flush(&mut self, steps: &mut Vec<(u32, Step)>) {
        if let Some(pos) = self.first.take() {
            steps.push((
                pos,
                Step::Cidrs {
                    axis: self.axis,
                    v4: ranges(std::mem::take(&mut self.v4)),
                    v6: ranges(std::mem::take(&mut self.v6)),
                },
            ));
        }
    }
}

pub(crate) type Sets = HashMap<String, Arc<RuleSet>>;

type SiteRef = std::sync::Weak<dyn Fn(&str) -> bool + Send + Sync>;

/// Only borrow live matchers from the preceding generation. A provider
/// dropped from the graph must not pin a mapping or a compiled regex.
pub(crate) struct SiteCache {
    identity: crate::geo::FileIdentity,
    loader: crate::geo::Loader,
    matcher: crate::geo::Matcher,
    lists: HashMap<String, SiteRef>,
}

/// Compiling one generation opens the database only for a GEOSITE rule.
/// Classical providers and logical expressions share each list's matcher.
pub(crate) struct SiteIndex<'a> {
    root: &'a Path,
    db: Option<crate::geo::Sites>,
    loader: crate::geo::Loader,
    matcher: crate::geo::Matcher,
    lists: HashMap<String, SiteRef>,
    previous: Option<&'a SiteCache>,
}

impl<'a> SiteIndex<'a> {
    #[cfg(test)]
    pub(crate) fn new(root: &'a Path) -> Self {
        Self::configured(root, Default::default(), Default::default())
    }

    pub(crate) fn configured(
        root: &'a Path,
        loader: crate::geo::Loader,
        matcher: crate::geo::Matcher,
    ) -> Self {
        Self {
            root,
            loader,
            matcher,
            db: None,
            lists: HashMap::new(),
            previous: None,
        }
    }

    pub(crate) fn reuse(mut self, previous: Option<&'a SiteCache>) -> Self {
        self.previous =
            previous.filter(|cache| cache.loader == self.loader && cache.matcher == self.matcher);
        self
    }

    pub(crate) fn into_cache(mut self) -> Option<Box<SiteCache>> {
        let db = self.db?;
        self.lists.retain(|_, entry| entry.strong_count() != 0);
        if self.lists.is_empty() {
            return None;
        }
        Some(Box::new(SiteCache {
            identity: db.identity,
            loader: self.loader,
            matcher: self.matcher,
            lists: self.lists,
        }))
    }

    fn db(&mut self) -> Result<&crate::geo::Sites, &'static str> {
        if self.db.is_none() {
            self.db = Some(
                crate::geo::Sites::configured(self.root, self.loader, self.matcher)
                    .map_err(|_| "cannot open geosite.dat")?,
            );
        }
        Ok(self.db.as_ref().unwrap())
    }
    pub(crate) fn identity(&mut self) -> Result<crate::geo::FileIdentity, &'static str> {
        Ok(self.db()?.identity)
    }
    pub(crate) fn matcher(&mut self, name: &str) -> Result<meow_dns::DomainMatcher, &'static str> {
        let key = name.trim().to_ascii_lowercase();
        if let Some(matcher) = self.lists.get(&key).and_then(SiteRef::upgrade) {
            return Ok(matcher);
        }
        // Check identity on the same descriptor used to compile any new
        // category. A rename racing this load cannot mix two generations.
        let identity = self.identity()?;
        let prior = self
            .previous
            .filter(|cache| cache.identity == identity)
            .and_then(|cache| cache.lists.get(&key))
            .and_then(SiteRef::upgrade);
        let matcher = match prior {
            Some(matcher) => matcher,
            None => self
                .db()?
                .matcher(&key)
                .map_err(|_| "invalid or missing GEOSITE list")?,
        };
        self.lists.insert(key, Arc::downgrade(&matcher));
        Ok(matcher)
    }
}

pub(crate) struct RuleSet {
    pub len: usize,
    pub data: SetData,
}

pub(crate) enum SetData {
    Domains(Box<DomainTrie<()>>),
    Ips {
        v4: Box<[(u32, u32)]>,
        v6: Box<[(u128, u128)]>,
    },
    Classical(Box<Rules>),
}

impl RuleSet {
    pub(crate) fn uses_sites(&self) -> bool {
        matches!(&self.data, SetData::Classical(rules) if rules.other.iter()
            .any(|(_,step)| matches!(step,Step::Test(Predicate::GeoSite(..)))))
    }

    pub(crate) fn domain_hit(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        let lowered;
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            lowered = host.to_ascii_lowercase();
            &lowered
        } else {
            host
        };
        match &self.data {
            SetData::Domains(tree) => tree.search_normalized(host).is_some(),
            SetData::Classical(rules) => rules.domain_target(host).is_some(),
            SetData::Ips { .. } => false,
        }
    }
}

pub(crate) fn merge_ranges<T: Copy + Ord + Into<u128>>(mut spans: Vec<(T, T)>) -> Box<[(T, T)]> {
    spans.sort_unstable();
    let mut end = 0;
    for i in 0..spans.len() {
        let (a, b) = spans[i];
        if end != 0 && a.into() <= spans[end - 1].1.into().saturating_add(1) {
            spans[end - 1].1 = spans[end - 1].1.max(b);
        } else {
            spans[end] = (a, b);
            end += 1;
        }
    }
    spans.truncate(end);
    spans.into()
}

pub(crate) fn in_ranges<T: Ord + Copy>(ranges: &[(T, T)], address: T) -> bool {
    let pos = ranges.partition_point(|r| r.0 <= address);
    pos > 0 && address <= ranges[pos - 1].1
}

type Addresses<'a, 'f> = dyn FnMut(bool) -> Result<&'a [IpAddr], Decision<'static>> + 'f;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Axis {
    #[default]
    Resolve,
    Known,
    Source,
}

impl Axis {
    fn ips<'a>(
        self,
        q: &Query<'a>,
        addresses: &mut Addresses<'a, '_>,
    ) -> Result<&'a [IpAddr], Decision<'static>> {
        match self {
            Self::Source => Ok(q.src_ips),
            Self::Known => addresses(true),
            Self::Resolve => addresses(false),
        }
    }
}

impl Rules {
    #[cfg(test)]
    pub fn compile(lines: &[String]) -> Result<Self, String> {
        Self::with_sets(lines, &Sets::new(), &mut SiteIndex::new(Path::new(".")))
    }

    pub(crate) fn with_sets(
        lines: &[String],
        sets: &Sets,
        sites: &mut SiteIndex<'_>,
    ) -> Result<Self, String> {
        Self::build(
            lines.iter().map(String::as_str),
            Some(sets),
            sites,
            &SubRules::new(),
            RuleState::new(lines.len()),
        )
    }

    pub(crate) fn classical<'a>(
        lines: impl Iterator<Item = &'a str>,
        sites: &mut SiteIndex<'_>,
    ) -> Result<Self, String> {
        Self::build(lines, None, sites, &SubRules::new(), RuleState::default())
    }

    /// Reuse routing's source order and compiled indices. DNS has no
    /// addresses, process metadata or inbound tuple and must never try to
    /// resolve the host to evaluate a classical provider.
    pub(crate) fn domain_target(&self, host: &str) -> Option<&str> {
        let best = self.keywords.find(host, self.domains.find(host));
        for (pos, step) in &self.other {
            if *pos >= best {
                break;
            }
            let Step::Test(predicate) = step else {
                continue;
            };
            let matched = match predicate {
                Predicate::GeoSite(matcher, invert) => matcher(host) != *invert,
                Predicate::Pattern(pattern, RuleType::DomainRegex | RuleType::DomainWildcard) => {
                    pattern.matches(host).unwrap_or(false)
                }
                Predicate::Set(set, _) => set.domain_hit(host),
                Predicate::Match => !self.actions.is_empty(),
                _ => false,
            };
            if matched {
                return self.hit(*pos).map(|(_, action)| action);
            }
        }
        self.hit(best).map(|(_, action)| action)
    }

    pub(crate) fn validate_fake_ip(&self) -> Result<(), &'static str> {
        if self.kinds.iter().any(|kind| {
            !matches!(
                kind,
                RuleType::Domain
                    | RuleType::DomainSuffix
                    | RuleType::DomainKeyword
                    | RuleType::DomainRegex
                    | RuleType::DomainWildcard
                    | RuleType::GeoSite
                    | RuleType::RuleSet
                    | RuleType::Match
            )
        }) {
            return Err("fake-ip-filter requires domain rules or MATCH");
        }
        if self.actions.contains(&NEVER)
            || self.names.iter().any(|action| {
                !action.eq_ignore_ascii_case("real-ip") && !action.eq_ignore_ascii_case("fake-ip")
            })
        {
            return Err("invalid fake-ip-filter action");
        }
        if self.other.iter().any(|(_, step)| {
            matches!(step, Step::Test(Predicate::Set(set, _))
            if matches!(set.data,SetData::Ips{..}))
        }) {
            return Err("IP rule provider is invalid in fake-ip-filter");
        }
        Ok(())
    }

    fn build<'a>(
        lines: impl Iterator<Item = &'a str>,
        sets: Option<&Sets>,
        sites: &mut SiteIndex<'_>,
        blocks: &SubRules,
        state: RuleState,
    ) -> Result<Self, String> {
        let empty = Sets::new();
        let top = sets.is_some();
        let sets = sets.unwrap_or(&empty);
        let mut kinds = Vec::new();
        let mut ends = Vec::new();
        let min_lines = lines.size_hint().0;
        if min_lines >= NEVER as usize {
            return Err("too many rules".into());
        }
        let mut targets = HashMap::<&str, u32>::new();
        let mut names = Vec::new();
        let mut intern = |target: &'a str| {
            if target == "PASS-RULE" {
                return NEVER;
            }
            *targets.entry(target).or_insert_with(|| {
                let id = names.len() as u32;
                names.push(Box::<str>::from(target));
                id
            })
        };
        let mut actions = Vec::with_capacity(if top { min_lines } else { 0 });
        let mut domains = Domains::default();
        let mut keywords = Vec::new();
        let mut batch = Batch::default();
        let mut other = Vec::new();
        for (idx, line) in lines.enumerate() {
            let pos = u32::try_from(idx).map_err(|_| "too many rules")?;
            if pos == NEVER {
                return Err("too many rules".into());
            }
            if top && sub::is_call(line) {
                let reference =
                    sub::reference(line).map_err(|e| format!("rule {}: {e}", idx + 1))?;
                let call = reference
                    .compile(blocks, sets, sites)
                    .map_err(|e| format!("rule {}: {e}", idx + 1))?;
                let guard = reference.condition.unwrap_or(reference.name);
                if call.condition.has_private_user() {
                    push_guard_payload(&mut domains.text, guard);
                } else {
                    domains.text.push_str(guard);
                }
                batch.flush(&mut other);
                other.push((
                    pos,
                    if state.disabled.contains(&pos) {
                        Step::Disabled(Some(call.name), -1)
                    } else {
                        Step::Call(call)
                    },
                ));
                kinds.push(RuleType::SubRule);
                actions.push(reference.fallback.map_or(NEVER, &mut intern));
                ends.push(u32::try_from(domains.text.len()).map_err(|_| "rule payload too large")?);
                continue;
            }
            let (predicate, action, payload) = parse(line, top, false, sets, sites)
                .map_err(|e| format!("rule {}: {e}", idx + 1))?;
            if top {
                actions.push(intern(action));
                kinds.push(predicate.kind());
                if state.disabled.contains(&pos) {
                    // Omit disabled entries before deduplication and the
                    // interval sweep, retaining all source positions. A
                    // disabled resolving CIDR must not trigger a DNS lookup.
                    match &predicate {
                        Predicate::Domain(name, _) if action != "PASS-RULE" => {
                            domains.text.push_str(name)
                        }
                        Predicate::Match => {}
                        Predicate::Set(set, _) => {
                            batch.flush(&mut other);
                            other.push((pos, Step::Disabled(None, set.len as i64)));
                            domains.text.push_str(&payload);
                        }
                        _ => domains.text.push_str(&payload),
                    }
                    ends.push(
                        u32::try_from(domains.text.len()).map_err(|_| "rule payload too large")?,
                    );
                    continue;
                }
                if action == "PASS-RULE" {
                    // Even a pass can make a resolved IP visible to later
                    // no-resolve rules. Keep its position in the ordered scan.
                    batch.flush(&mut other);
                    other.push((pos, Step::Pass(predicate)));
                    domains.text.push_str(&payload);
                    ends.push(
                        u32::try_from(domains.text.len()).map_err(|_| "rule payload too large")?,
                    );
                    continue;
                }
                if !matches!(predicate, Predicate::Domain(..) | Predicate::Match) {
                    // The dashboard and trace share one compiled payload.
                    domains.text.push_str(&payload);
                }
            }
            match predicate {
                Predicate::Domain(name, suffix) => domains.push(&name, suffix, pos)?,
                Predicate::Keyword(word) => keywords.push((word, pos)),
                Predicate::Cidr(net, axis) => {
                    // A resolving batch already exposes all later destination
                    // addresses. A source or no-resolve batch never does.
                    if batch.axis != axis && !(batch.axis == Axis::Resolve && axis == Axis::Known) {
                        batch.flush(&mut other);
                    }
                    batch.push(pos, net, axis);
                }
                p => {
                    batch.flush(&mut other);
                    other.push((pos, Step::Test(p)));
                }
            }
            if top {
                ends.push(u32::try_from(domains.text.len()).map_err(|_| "rule payload too large")?);
            }
        }
        batch.flush(&mut other);
        Ok(Self {
            state,
            block_id: NEVER,
            names: names.into(),
            actions: actions.into(),
            ends: ends.into(),
            kinds: kinds.into(),
            domains: domains.finish(),
            keywords: Keywords::build(keywords),
            other: other.into(),
        })
    }

    pub fn geoip_codes<'a>(&'a self, codes: &mut BTreeSet<&'a str>) {
        // Each compiled block is visited separately. Do not descend into
        // shared subrules again, but include their call conditions.
        for (_, step) in &*self.other {
            match step {
                Step::Test(p) | Step::Pass(p) => p.geoip_codes(codes),
                Step::Call(call) => call.condition.geoip_codes(codes),
                Step::Cidrs { .. } | Step::Disabled(..) => {}
            }
        }
    }

    #[cfg(test)]
    pub fn needs_geoip(&self) -> bool {
        let mut codes = BTreeSet::new();
        self.geoip_codes(&mut codes);
        !codes.is_empty()
    }

    pub fn display(&self) -> impl Serialize + '_ {
        DisplayRules(self)
    }

    pub fn targets(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(AsRef::as_ref)
    }

    pub(crate) fn default_target(&self) -> Option<&str> {
        if self.kinds.last() != Some(&RuleType::Match) {
            return None;
        }
        let last = self.actions.len().checked_sub(1)? as u32;
        if self.state.disabled.contains(&last) || self.actions[last as usize] == NEVER {
            return None;
        }
        self.hit(last).map(|(_, name)| name)
    }

    pub fn len(&self) -> usize {
        self.actions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    fn hit(&self, pos: u32) -> Option<(u32, &str)> {
        if pos == NEVER {
            return None;
        }
        // Classical RULE-SET predicates carry no action and consume only
        // the presence of a match.
        let target = self
            .actions
            .get(pos as usize)
            .map_or("", |&id| &*self.names[id as usize]);
        Some((pos, target))
    }

    /// Resume by calling again with the requested metadata filled in.
    /// A later indexed hit bounds the ordered scan but cannot bypass a
    /// preceding process, geographic or logical predicate.
    #[cfg(test)]
    pub fn decide(&self, q: &Query<'_>, geo: impl Fn(IpAddr, &str) -> bool) -> Decision<'_> {
        self.decide_traced(q, geo).0
    }

    pub fn decide_traced(
        &self,
        q: &Query<'_>,
        geo: impl Fn(IpAddr, &str) -> bool,
    ) -> (Decision<'_>, Option<(&str, &str)>) {
        self.decide_eligible(q, geo, |_| true)
    }

    pub(crate) fn decide_eligible(
        &self,
        q: &Query<'_>,
        geo: impl Fn(IpAddr, &str) -> bool,
        accept: impl Fn(&str) -> bool,
    ) -> (Decision<'_>, Option<(&str, &str)>) {
        if self.is_empty() {
            return (Decision::Miss, None);
        }
        let host = q.host.trim_end_matches('.');
        let host = if host.bytes().any(|c| c.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        };
        // On replay, freshly resolved IPs are visible only from the
        // condition that requested DNS, including inside AND/OR/NOT.
        let mut visible = if q.resolved && !host.is_empty() {
            &[][..]
        } else {
            q.ips
        };
        let mut addresses = |no_resolve: bool| {
            if !no_resolve {
                if !q.resolved && q.ips.is_empty() && !host.is_empty() {
                    return Err(Decision::Resolve);
                }
                visible = q.ips;
            }
            Ok(visible)
        };
        let first = self.evaluate(q, &host, &geo, &mut addresses, &mut sub::Visits::default());
        let result = match first {
            Ok(Some((pos, target))) if !accept(target) => {
                // Delay statistics until the metadata replay is complete.
                // mihomo counts a predicate hit even when its target is skipped.
                let mut skipped = Vec::new();
                let next = self.resume_after(pos, q, &host, &geo, &mut addresses, |i, name| {
                    if accept(name) {
                        return true;
                    }
                    skipped.push(i);
                    false
                });
                if next.is_ok() {
                    self.state.record(pos as usize);
                    for index in skipped {
                        self.state.record(index as usize);
                    }
                }
                next
            }
            result => result,
        };
        match result {
            Ok(None) => (Decision::Miss, None),
            Ok(Some((pos, target))) => {
                let index = pos as usize;
                self.state.record(index);
                (
                    Decision::Route(target),
                    Some((self.kinds[index].mihomo_name(), self.payload(index))),
                )
            }
            Err(request) => (request, None),
        }
    }

    fn payload(&self, index: usize) -> &str {
        let start = if index == 0 {
            0
        } else {
            self.ends[index - 1] as usize
        };
        &self.domains.text[start..self.ends[index] as usize]
    }

    /// Only reached after a matching target was ineligible. The domain and
    /// CIDR indices deliberately retain just the earliest winner. Read the
    /// remaining source positions from the existing dashboard arena to recover
    /// shadowed duplicates and overlaps without a second index. Preserve the
    /// current DNS visibility, including when resuming inside a CIDR batch.
    fn resume_after<'a>(
        &self,
        after: u32,
        q: &Query<'a>,
        host: &str,
        geo: &impl Fn(IpAddr, &str) -> bool,
        addresses: &mut Addresses<'a, '_>,
        mut accept: impl FnMut(u32, &str) -> bool,
    ) -> Result<Option<(u32, &str)>, Decision<'static>> {
        let mut cursor = self.other.partition_point(|(pos, _)| *pos <= after);
        for pos in after + 1..self.actions.len() as u32 {
            let i = pos as usize;
            let step = self.other.get(cursor).filter(|(p, _)| *p == pos);
            cursor += usize::from(step.is_some());
            if self.state.disabled.contains(&pos) {
                continue;
            }
            let hit = match step.map(|(_, s)| s) {
                Some(Step::Disabled(..)) => continue,
                Some(Step::Pass(p)) => {
                    p.test(q, host, geo, addresses)?;
                    continue;
                }
                Some(Step::Test(p)) => p.test(q, host, geo, addresses)?,
                Some(Step::Call(call)) => {
                    if !call.condition.test(q, host, geo, addresses)? {
                        continue;
                    }
                    // A SUB-RULE yields one target. If it is ineligible, the
                    // caller advances past this call, not within the child.
                    if let Some((_, name)) =
                        call.block
                            .evaluate(q, host, geo, addresses, &mut sub::Visits::default())?
                    {
                        if accept(pos, name) {
                            return Ok(Some((pos, name)));
                        }
                        continue;
                    }
                    self.actions[i] != NEVER
                }
                Some(Step::Cidrs { .. }) | None => {
                    let value = self.payload(i);
                    match self.kinds[i] {
                        RuleType::Domain => host == value,
                        RuleType::DomainSuffix => {
                            host == value
                                || host
                                    .strip_suffix(value)
                                    .is_some_and(|prefix| prefix.ends_with('.'))
                        }
                        RuleType::DomainKeyword => host
                            .as_bytes()
                            .windows(value.len())
                            .any(|part| part.eq_ignore_ascii_case(value.as_bytes())),
                        RuleType::IpCidr | RuleType::SrcIpCidr => {
                            let Step::Cidrs { axis, .. } = &self.other[cursor - 1].1 else {
                                unreachable!("CIDR outside its batch")
                            };
                            let ips = axis.ips(q, addresses)?;
                            !ips.is_empty() && {
                                let net = value.parse::<IpNet>().expect("validated CIDR");
                                ips.iter().any(|ip| net.contains(ip))
                            }
                        }
                        _ => unreachable!("non-indexed predicate missing from ordered steps"),
                    }
                }
            };
            if hit
                && let Some((_, name)) = self.hit(pos)
                && accept(pos, name)
            {
                return Ok(Some((pos, name)));
            }
        }
        Ok(None)
    }

    fn evaluate<'a>(
        &self,
        q: &Query<'a>,
        host: &str,
        geo: &impl Fn(IpAddr, &str) -> bool,
        addresses: &mut Addresses<'a, '_>,
        visits: &mut sub::Visits,
    ) -> Result<Option<(u32, &str)>, Decision<'static>> {
        let mut best = self.keywords.find(host, self.domains.find(host));
        for (pos, step) in &self.other {
            if *pos >= best {
                break;
            }
            match step {
                Step::Disabled(..) => continue,
                Step::Test(p) => {
                    if p.test(q, host, geo, addresses)? {
                        return Ok(self.hit(*pos));
                    }
                }
                Step::Pass(p) => {
                    p.test(q, host, geo, addresses)?;
                }
                Step::Call(call) => {
                    if !call.condition.test(q, host, geo, addresses)? {
                        continue;
                    }
                    if visits.first(call.block.block_id, !addresses(true)?.is_empty())
                        && let Some((_, target)) =
                            call.block.evaluate(q, host, geo, addresses, visits)?
                    {
                        return Ok(Some((*pos, target)));
                    }
                    if self.actions[*pos as usize] != NEVER {
                        return Ok(self.hit(*pos));
                    }
                }
                Step::Cidrs { axis, v4, v6 } => {
                    for &ip in axis.ips(q, addresses)? {
                        best = best.min(match ip {
                            IpAddr::V4(ip) => lookup(v4, u32::from(ip)),
                            IpAddr::V6(ip) => lookup(v6, u128::from(ip)),
                        });
                        if best == *pos {
                            return Ok(self.hit(best));
                        }
                    }
                }
            }
        }
        Ok(self.hit(best))
    }
}

struct DisplayRules<'a>(&'a Rules);

impl Serialize for DisplayRules<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Row<'a> {
            index: usize,
            #[serde(rename = "type")]
            kind: &'static str,
            payload: &'a str,
            proxy: &'a str,
            size: i64,
            extra: state::Extra,
        }
        let r = self.0;
        let mut start = 0usize;
        serializer.collect_seq(r.kinds.iter().enumerate().map(|(index, kind)| {
            let end = r.ends[index] as usize;
            let payload = &r.domains.text[start..end];
            start = end;
            let step = if matches!(kind, RuleType::RuleSet | RuleType::SubRule) {
                r.other
                    .binary_search_by_key(&(index as u32), |entry| entry.0)
                    .ok()
                    .map(|pos| &r.other[pos].1)
            } else {
                None
            };
            let size = match step {
                Some(Step::Disabled(_, size)) => *size,
                Some(Step::Test(Predicate::Set(set, _)) | Step::Pass(Predicate::Set(set, _))) => {
                    set.len as i64
                }
                _ => -1,
            };
            let proxy = match step {
                Some(Step::Disabled(Some(name), _)) => name.as_ref(),
                Some(Step::Call(call)) => call.name.as_ref(),
                _ if r.actions[index] == NEVER => "PASS-RULE",
                _ => &r.names[r.actions[index] as usize],
            };
            Row {
                index,
                kind: kind.mihomo_name(),
                payload,
                proxy,
                size,
                extra: r.state.extra(index),
            }
        }))
    }
}

// Keep the common linear-time regex engine on the hot path. Only syntax
// that actually requires lookaround or backreferences gets a bounded VM.
// If the VM exhausts its budget, propagate the error through NOT as well.
enum Pattern {
    DomainGlob(Box<[u8]>),
    Linear(regex::Regex),
    Extended(fancy_regex::Regex),
}
impl Pattern {
    fn compile(pattern: &str) -> Result<Box<Self>, &'static str> {
        if pattern.len() > 16 * 1024 {
            return Err("oversized expression");
        }
        if let Ok(re) = regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(2 << 20)
            .build()
        {
            return Ok(Box::new(Self::Linear(re)));
        }
        let re = fancy_regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .backtrack_limit(100_000)
            .delegate_size_limit(2 << 20)
            .build()
            .map_err(|_| "invalid expression")?;
        Ok(Box::new(Self::Extended(re)))
    }
    fn matches(&self, value: &str) -> Result<bool, Decision<'static>> {
        if value.is_empty() {
            return Ok(false);
        }
        match self {
            Self::DomainGlob(pattern) => Ok(domain_glob(pattern, value.as_bytes())),
            Self::Linear(re) => Ok(re.is_match(value)),
            Self::Extended(re) => re.is_match(value).map_err(|_| Decision::PatternLimit),
        }
    }
}

// A routing wildcard is anchored to the entire host. In contrast to a
// DNS trie label, '*' can cross dots. Only the latest star needs a retry
// position, so a match does not allocate a regex program or scratch space.
fn domain_glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pattern_at, mut input_at) = (0, 0);
    let mut star = None;
    while input_at < text.len() {
        match pattern.get(pattern_at) {
            Some(b'*') => {
                pattern_at += 1;
                star = Some((pattern_at, input_at));
            }
            Some(c) if *c == b'?' || c.eq_ignore_ascii_case(&text[input_at]) => {
                input_at += 1;
                pattern_at += 1;
            }
            _ => {
                let Some((resume, end)) = &mut star else {
                    return false;
                };
                *end += 1;
                pattern_at = *resume;
                input_at = *end;
            }
        }
    }
    pattern[pattern_at..].iter().all(|&p| p == b'*')
}

fn suffix_matches(net: &IpNet, ip: IpAddr) -> bool {
    let equal_bits = match (net.addr(), ip) {
        (IpAddr::V4(x), IpAddr::V4(y)) => (u32::from(x) ^ u32::from(y)).trailing_zeros(),
        (IpAddr::V6(x), IpAddr::V6(y)) => (u128::from(x) ^ u128::from(y)).trailing_zeros(),
        _ => return false,
    };
    equal_bits >= u32::from(net.prefix_len())
}

pub(crate) fn local_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
    }
}

enum Predicate {
    Set(Arc<RuleSet>, Axis),
    Pattern(Box<Pattern>, RuleType),
    Domain(Box<str>, bool),
    Keyword(Box<str>),
    Cidr(IpNet, Axis),
    Suffix(IpNet, Axis),
    Geo(Box<str>, Axis),
    GeoSite(meow_dns::DomainMatcher, bool),
    Process(Box<str>, bool),
    Network(bool),
    Inbound(Box<[ConnType]>),
    InName(Box<str>),
    InUser(Box<str>),
    Port(Box<[(u16, u16)]>, RuleType),
    Uid(Box<[(u32, u32)]>),
    And(Box<[Self]>),
    Or(Box<[Self]>),
    Not(Box<Self>),
    Match,
}

impl Predicate {
    fn has_private_user(&self) -> bool {
        match self {
            Self::InUser(user) => crate::listeners::private_user(user),
            Self::And(children) | Self::Or(children) => children.iter().any(Self::has_private_user),
            Self::Not(child) => child.has_private_user(),
            _ => false,
        }
    }

    fn kind(&self) -> RuleType {
        match self {
            Self::Set(..) => RuleType::RuleSet,
            Self::Domain(_, true) => RuleType::DomainSuffix,
            Self::Domain(_, false) => RuleType::Domain,
            Self::Pattern(_, kind) => *kind,
            Self::Keyword(_) => RuleType::DomainKeyword,
            Self::Cidr(_, Axis::Source) => RuleType::SrcIpCidr,
            Self::Cidr(..) => RuleType::IpCidr,
            Self::Suffix(_, Axis::Source) => RuleType::SrcIpSuffix,
            Self::Suffix(..) => RuleType::IpSuffix,
            Self::Geo(_, Axis::Source) => RuleType::SrcGeoIp,
            Self::Geo(..) => RuleType::GeoIp,
            Self::GeoSite(..) => RuleType::GeoSite,
            Self::Process(_, true) => RuleType::ProcessPath,
            Self::Process(_, false) => RuleType::ProcessName,
            Self::Network(_) => RuleType::Network,
            Self::Inbound(_) => RuleType::InType,
            Self::InName(_) => RuleType::InName,
            Self::InUser(_) => RuleType::InUser,
            Self::Port(_, kind) => *kind,
            Self::Uid(_) => RuleType::Uid,
            Self::And(_) => RuleType::And,
            Self::Or(_) => RuleType::Or,
            Self::Not(_) => RuleType::Not,
            Self::Match => RuleType::Match,
        }
    }
    fn geoip_codes<'a>(&'a self, codes: &mut BTreeSet<&'a str>) {
        match self {
            Self::Geo(code, _) if !matches!(&**code, "LAN" | "PRIVATE") => {
                codes.insert(code);
            }
            Self::Set(set, _) => {
                if let SetData::Classical(r) = &set.data {
                    r.geoip_codes(codes);
                }
            }
            Self::And(c) | Self::Or(c) => c.iter().for_each(|p| p.geoip_codes(codes)),
            Self::Not(c) => c.geoip_codes(codes),
            _ => {}
        }
    }

    fn test<'a>(
        &self,
        q: &Query<'a>,
        host: &str,
        geo: &impl Fn(IpAddr, &str) -> bool,
        addresses: &mut Addresses<'a, '_>,
    ) -> Result<bool, Decision<'static>> {
        Ok(match self {
            Self::Pattern(pattern, kind) => {
                let value = match kind {
                    RuleType::DomainRegex | RuleType::DomainWildcard => host,
                    RuleType::ProcessNameRegex | RuleType::ProcessNameWildcard => {
                        q.process.ok_or(Decision::Process)?
                    }
                    _ => {
                        q.process.ok_or(Decision::Process)?;
                        q.process_path
                    }
                };
                pattern.matches(value)?
            }
            Self::Set(_, Axis::Source) if q.src_ips.is_empty() => false,
            Self::Set(set, axis) => match &set.data {
                SetData::Domains(tree) => {
                    !host.is_empty() && tree.search_normalized(host).is_some()
                }
                SetData::Ips { v4, v6 } => axis.ips(q, addresses)?.iter().any(|ip| match ip {
                    IpAddr::V4(ip) => in_ranges(v4, u32::from(*ip)),
                    IpAddr::V6(ip) => in_ranges(v6, u128::from(*ip)),
                }),
                SetData::Classical(rules) if *axis == Axis::Source => {
                    // Swap address/port pairs without materializing a second
                    // DNS result or exposing future answers on DNS replay.
                    let swapped = Query {
                        ips: q.src_ips,
                        src_ips: addresses(true)?,
                        port: q.src_port,
                        src_port: q.port,
                        ..*q
                    };
                    rules
                        .evaluate(
                            &swapped,
                            host,
                            geo,
                            &mut |_| Ok(q.src_ips),
                            &mut sub::Visits::default(),
                        )?
                        .is_some()
                }
                SetData::Classical(rules) => {
                    let mut lookup = |skip| addresses(*axis == Axis::Known || skip);
                    rules
                        .evaluate(q, host, geo, &mut lookup, &mut sub::Visits::default())?
                        .is_some()
                }
            },
            Self::Domain(d, suffix) => {
                host == d.as_ref()
                    || (*suffix
                        && host
                            .strip_suffix(d.as_ref())
                            .is_some_and(|head| head.ends_with('.')))
            }
            Self::Keyword(k) => host.contains(k.as_ref()),
            Self::Cidr(net, axis) => axis.ips(q, addresses)?.iter().any(|ip| net.contains(ip)),
            Self::Suffix(net, axis) => axis
                .ips(q, addresses)?
                .iter()
                .any(|&ip| suffix_matches(net, ip)),
            Self::GeoSite(matcher, invert) => !host.is_empty() && matcher(host) != *invert,
            Self::Geo(country, axis) => {
                axis.ips(q, addresses)?.iter().any(|&ip| match &**country {
                    "LAN" | "PRIVATE" => local_ip(ip),
                    _ => geo(ip, country),
                })
            }
            Self::Process(name, path) => {
                let process = q.process.ok_or(Decision::Process)?;
                if *path {
                    !q.process_path.is_empty() && q.process_path.eq_ignore_ascii_case(name)
                } else {
                    process
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or("")
                        .eq_ignore_ascii_case(name)
                }
            }
            Self::Uid(ranges) => {
                q.process.ok_or(Decision::Process)?;
                q.uid.is_some_and(|uid| in_ranges(ranges, uid))
            }
            Self::Network(udp) => q.udp == *udp,
            Self::Inbound(kinds) => q.inbound.is_some_and(|k| kinds.contains(&k)),
            Self::InName(name) => !q.inbound_name.is_empty() && q.inbound_name == &**name,
            Self::InUser(user) => !q.inbound_user.is_empty() && q.inbound_user == &**user,
            Self::Port(ranges, kind) => {
                let port = match kind {
                    RuleType::SrcPort => q.src_port,
                    RuleType::InPort => q.inbound_port,
                    _ => q.port,
                };
                port != 0 && in_ranges(ranges, port)
            }
            Self::And(children) => {
                for child in children {
                    if !child.test(q, host, geo, addresses)? {
                        return Ok(false);
                    }
                }
                true
            }
            Self::Or(children) => {
                for child in children {
                    if child.test(q, host, geo, addresses)? {
                        return Ok(true);
                    }
                }
                false
            }
            Self::Not(child) => !child.test(q, host, geo, addresses)?,
            Self::Match => true,
        })
    }
}

// SUB-RULE exposes the original parenthesized condition, including case and
// spacing. Copy it verbatim except for private IN-USER fields at any depth.
fn push_guard_payload(out: &mut String, guard: &str) {
    let mut start = 0;
    let mut copied = 0;
    let mut user = false;
    for (end, delimiter) in guard.match_indices(['(', ')', ',']) {
        let raw = &guard[start..end];
        let field = raw.trim();
        if user && crate::listeners::private_user(field) {
            let offset = start + raw.len() - raw.trim_start().len();
            out.push_str(&guard[copied..offset]);
            out.push_str("<redacted>");
            copied = offset + field.len();
        }
        user = delimiter == "," && field.eq_ignore_ascii_case("IN-USER");
        start = end + 1;
    }
    out.push_str(&guard[copied..]);
}

// Split only top-level commas. Bound depth before recursively parsing an
// untrusted subscription and keep errors free of private values.
fn fields(line: &str) -> Result<Vec<&str>, &'static str> {
    let mut parts = Vec::with_capacity(4);
    let (mut depth, mut start) = (0, 0);
    let (mut escaped, mut class) = (false, false);
    for (i, b) in line.bytes().enumerate() {
        // Parentheses in escaped regex literals and character classes are
        // data, not the boundaries of nested logical conditions.
        if depth > 0 {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'[' {
                class = true;
            }
            if b == b']' {
                class = false;
            }
            if class {
                continue;
            }
        }
        match b {
            b'(' if depth >= 64 => return Err("nesting limit exceeded"),
            b'(' => depth += 1,
            b')' if depth == 0 => return Err("unbalanced parentheses"),
            b')' => depth -= 1,
            b',' if depth == 0 => {
                parts.push(line[start..i].trim());
                start = i + 1;
            }
            _ => (),
        }
    }
    if depth != 0 {
        return Err("unbalanced parentheses");
    }
    parts.push(line[start..].trim());
    if parts.iter().any(|p| p.is_empty()) {
        return Err("missing field");
    }
    Ok(parts)
}

fn unwrap_group(s: &str) -> Result<&str, &'static str> {
    s.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or("expected parenthesized condition")
}

fn numeric_ranges<T: std::str::FromStr + Ord + Copy>(
    value: &str,
) -> Result<Box<[(T, T)]>, &'static str> {
    let mut ranges = Vec::new();
    for part in value.split(['/', ',']) {
        let (left, right) = part.split_once('-').unwrap_or((part, part));
        let low = left
            .trim()
            .parse::<T>()
            .map_err(|_| "invalid range start")?;
        let high = right.trim().parse::<T>().map_err(|_| "invalid range end")?;
        if low > high {
            return Err("reversed range");
        }
        ranges.push((low, high));
    }
    ranges.sort_unstable();
    let mut count = 0;
    for idx in 0..ranges.len() {
        let (low, high) = ranges[idx];
        if count > 0 && low <= ranges[count - 1].1 {
            ranges[count - 1].1 = high.max(ranges[count - 1].1);
        } else {
            ranges[count] = (low, high);
            count += 1;
        }
    }
    ranges.truncate(count);
    Ok(ranges.into())
}

fn inbound_types(value: &str) -> Result<Box<[ConnType]>, &'static str> {
    use ConnType::*;
    let mut kinds = Vec::new();
    for item in value.split(['/', '|']) {
        let kind = match item.trim().to_ascii_uppercase().as_str() {
            "HTTP" => {
                kinds.push(Https);
                Http
            }
            "HTTPS" => Https,
            "SOCKS" | "SOCKS5" => Socks5,
            "SOCKS4" => Socks4,
            "SHADOWSOCKS" => Shadowsocks,
            "VMESS" => Vmess,
            "TUIC" => Tuic,
            "VLESS" => Vless,
            "ANYTLS" => Anytls,
            "HYSTERIA2" => Hysteria2,
            "TROJAN" => Trojan,
            "TUN" => Tun,
            "TPROXY" => TProxy,
            "REDIR" => Redir,
            "INNER" => Inner,
            "TUNNEL" => Tunnel,
            _ => return Err("unknown inbound type"),
        };
        kinds.push(kind);
    }
    Ok(kinds.into())
}

fn parse<'a>(
    line: &'a str,
    top: bool,
    inherited_no_resolve: bool,
    sets: &Sets,
    sites: &mut SiteIndex<'_>,
) -> Result<(Predicate, &'a str, Cow<'a, str>), &'static str> {
    let (head, rest) = line.split_once(',').unwrap_or((line, ""));
    let kind = head.trim().to_ascii_uppercase();
    // For regular expressions (e.g. a{2,4}) and numeric lists the target
    // is the last field. A classical or logical predicate has no target.
    if matches!(
        kind.as_str(),
        "DOMAIN-REGEX"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
            | "SRC-PORT"
            | "DST-PORT"
            | "IN-PORT"
            | "UID"
    ) {
        let (payload, action) = if top {
            rest.rsplit_once(',').ok_or("missing action")?
        } else {
            (rest, "")
        };
        let (payload, action) = (payload.trim(), action.trim());
        if payload.is_empty() || (top && action.is_empty()) {
            return Err("missing field");
        }
        let pred = match kind.as_str() {
            "UID" => Predicate::Uid(numeric_ranges(payload)?),
            "SRC-PORT" => Predicate::Port(numeric_ranges(payload)?, RuleType::SrcPort),
            "DST-PORT" => Predicate::Port(numeric_ranges(payload)?, RuleType::DstPort),
            "IN-PORT" => Predicate::Port(numeric_ranges(payload)?, RuleType::InPort),
            _ => Predicate::Pattern(
                Pattern::compile(payload)?,
                match kind.as_str() {
                    "DOMAIN-REGEX" => RuleType::DomainRegex,
                    "PROCESS-NAME-REGEX" => RuleType::ProcessNameRegex,
                    _ => RuleType::ProcessPathRegex,
                },
            ),
        };
        return Ok((pred, action, Cow::Borrowed(payload)));
    }
    let f = fields(line)?;
    let terminal = matches!(kind.as_str(), "MATCH" | "FINAL");
    let expected = 1 + usize::from(!terminal) + usize::from(top);
    if f.len() < expected {
        return Err("invalid field count");
    }
    let action = if top { f[expected - 1] } else { "" };
    if terminal {
        if f.len() != expected {
            return Err("invalid field count");
        }
        return Ok((Predicate::Match, action, Cow::Borrowed("")));
    }
    let value = f[1];
    let base = kind.strip_prefix("SRC-").unwrap_or(&kind);
    let ip_rule = matches!(base, "GEOIP" | "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX");
    let mut source = ip_rule && kind.starts_with("SRC-");
    let mut no_resolve = inherited_no_resolve;
    for flag in &f[expected..] {
        if flag.eq_ignore_ascii_case("src") && (ip_rule || kind == "RULE-SET") {
            source = true;
        } else if flag.eq_ignore_ascii_case("no-resolve")
            && (ip_rule || matches!(kind.as_str(), "AND" | "OR" | "NOT" | "RULE-SET" | "GEOSITE"))
        {
            no_resolve = true;
        } else {
            return Err("invalid rule flag");
        }
    }
    let axis = if source {
        Axis::Source
    } else if no_resolve {
        Axis::Known
    } else {
        Axis::Resolve
    };
    let predicate = match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" => {
            let domain = value.trim_end_matches('.');
            if domain.is_empty()
                || domain.starts_with('.')
                || domain.contains("..")
                || domain.contains('*')
            {
                return Err("invalid domain");
            }
            Predicate::Domain(domain.to_ascii_lowercase().into(), kind == "DOMAIN-SUFFIX")
        }
        "RULE-SET" => Predicate::Set(
            sets.get(value).ok_or("unknown rule provider")?.clone(),
            axis,
        ),
        "DOMAIN-WILDCARD" => {
            if value.len() > 16 * 1024 {
                return Err("oversized expression");
            }
            Predicate::Pattern(
                Box::new(Pattern::DomainGlob(value.as_bytes().into())),
                RuleType::DomainWildcard,
            )
        }
        "PROCESS-NAME-WILDCARD" | "PROCESS-PATH-WILDCARD" => {
            let pattern = format!(
                r"\A{}\z",
                regex::escape(value)
                    .replace(r"\*", ".*")
                    .replace(r"\?", ".")
            );
            let kind = if kind == "PROCESS-NAME-WILDCARD" {
                RuleType::ProcessNameWildcard
            } else {
                RuleType::ProcessPathWildcard
            };
            Predicate::Pattern(Pattern::compile(&pattern)?, kind)
        }
        "DOMAIN-KEYWORD" => Predicate::Keyword(value.to_ascii_lowercase().into()),
        "NETWORK" if value.eq_ignore_ascii_case("UDP") => Predicate::Network(true),
        "NETWORK" if value.eq_ignore_ascii_case("TCP") => Predicate::Network(false),
        "NETWORK" => return Err("expected TCP or UDP"),
        "IN-TYPE" => Predicate::Inbound(inbound_types(value)?),
        "IN-NAME" => Predicate::InName(value.into()),
        "IN-USER" => Predicate::InUser(value.into()),
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" | "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
            let net: IpNet = value.parse().map_err(|_| "invalid CIDR")?;
            if base == "IP-CIDR6" && net.addr().is_ipv4() {
                return Err("expected an IPv6 prefix");
            }
            if base == "IP-SUFFIX" {
                Predicate::Suffix(net, axis)
            } else {
                Predicate::Cidr(net, axis)
            }
        }
        "GEOIP" | "SRC-GEOIP" => Predicate::Geo(value.to_ascii_uppercase().into(), axis),
        "GEOSITE" => {
            let (name, invert) = value
                .strip_prefix('!')
                .map_or((value, false), |s| (s, true));
            Predicate::GeoSite(sites.matcher(name)?, invert)
        }
        "PROCESS-NAME" | "PROCESS-PATH" => Predicate::Process(value.into(), kind == "PROCESS-PATH"),
        "AND" | "OR" | "NOT" => {
            let children = fields(unwrap_group(value)?)?;
            let mut list = Vec::with_capacity(children.len());
            // Format each child as it is compiled, before the original
            // regex, port list or provider name is discarded. Match flags
            // belong to the predicate, not the mihomo display payload.
            let mut display = String::from(if kind == "NOT" { "(!" } else { "(" });
            for child in children {
                let (test, _, payload) =
                    parse(unwrap_group(child)?, false, no_resolve, sets, sites)?;
                if !list.is_empty() {
                    display.push_str(if kind == "AND" { " && " } else { " || " });
                }
                display.push('(');
                display.push_str(test.kind().mihomo_name());
                display.push(',');
                display.push_str(match &test {
                    Predicate::Domain(s, _) | Predicate::Keyword(s) | Predicate::Geo(s, _) => s,
                    _ => &payload,
                });
                display.push(')');
                list.push(test);
            }
            display.push(')');
            let logic = match kind.as_str() {
                "AND" => Predicate::And(list.into()),
                "OR" => Predicate::Or(list.into()),
                _ if list.len() == 1 => Predicate::Not(Box::new(list.pop().unwrap())),
                _ => return Err("NOT requires exactly one condition"),
            };
            return Ok((logic, action, Cow::Owned(display)));
        }
        _ => return Err("unsupported rule type"),
    };
    // mihomo publishes the same canonical IN-TYPE payload in the rule
    // listing, logical expressions and live connection traces.
    // Keep UUID-shaped account IDs in the predicate only. Rule lists and
    // connection traces (including nested expressions) share this view.
    let payload =
        if matches!(predicate, Predicate::InUser(_)) && crate::listeners::private_user(value) {
            Cow::Borrowed("<redacted>")
        } else if matches!(predicate, Predicate::Inbound(_))
            && value.bytes().any(|c| c.is_ascii_lowercase())
        {
            Cow::Owned(value.to_ascii_uppercase())
        } else {
            Cow::Borrowed(value)
        };
    Ok((predicate, action, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;

    fn rules(lines: &[&str]) -> Rules {
        let owned: Vec<_> = lines.iter().map(|s| s.to_string()).collect();
        Rules::compile(&owned).unwrap()
    }

    #[test]
    fn inbound_trace_normalizes_type_but_preserves_user_and_listener_case() {
        let r = rules(&[
            "IN-TYPE,vmess,first",
            "IN-NAME,CaseSensitive,second",
            "IN-USER,CaseUser,third",
        ]);
        assert_eq!(r.payload(0), "VMESS");
        assert_eq!(r.payload(1), "CaseSensitive");
        assert_eq!(r.payload(2), "CaseUser");
    }

    #[test]
    fn inbound_uuids_match_original_values_but_never_appear_in_rows_or_traces() {
        let first = "01234567-89ab-4cde-8fab-0123456789ab";
        let second = "A1234567-89AB-4CDE-8FAB-0123456789AB";
        let r = rules(&[
            &format!("IN-USER,{first},private"),
            &format!("AND,((NETWORK,TCP),(OR,((IN-USER,{second}),(IN-USER,CaseUser)))),nested"),
            "IN-USER,Alice,ordinary",
        ]);
        let nested = "((Network,TCP) && (OR,((InUser,<redacted>) || (InUser,CaseUser))))";
        let rows = serde_json::to_value(r.display()).unwrap();
        assert_eq!(rows[0]["payload"], "<redacted>");
        assert_eq!(rows[1]["payload"], nested);
        assert_eq!(rows[2]["payload"], "Alice");
        let json = rows.to_string();
        assert!(!json.contains(first) && !json.contains(second));
        let mut q = query("example.test");
        for (user, target, kind, payload) in [
            (first, "private", "InUser", "<redacted>"),
            (second, "nested", "AND", nested),
            ("CaseUser", "nested", "AND", nested),
            ("Alice", "ordinary", "InUser", "Alice"),
        ] {
            q.inbound_user = user;
            assert_eq!(
                r.decide_traced(&q, no_geo),
                (Route(target), Some((kind, payload)))
            );
        }
        for user in ["<redacted>", "caseuser", "alice"] {
            q.inbound_user = user;
            assert_eq!(r.decide_traced(&q, no_geo), (Miss, None));
        }
    }

    #[test]
    fn sub_rule_guards_keep_original_format_but_hide_private_users_even_when_disabled() {
        let id = "01234567-89ab-4cde-8fab-0123456789ab";
        let lines = [
            format!("SUB-RULE,(IN-USER,{id}),child"),
            format!("SUB-RULE,(OR,((in-user,  {id} ),(IN-USER,Alice))),child"),
            "SUB-RULE,(in-user, Bob),child".into(),
        ];
        let mut state = RuleState::new(lines.len());
        state.disabled.insert(0);
        let (r, _) = Rules::controlled(
            &lines,
            &HashMap::from([("child".into(), vec!["MATCH,via".into()])]),
            &Sets::new(),
            &mut SiteIndex::new(Path::new(".")),
            state,
        )
        .unwrap();
        let expected = "(OR,((in-user,  <redacted> ),(IN-USER,Alice)))";
        let rows = serde_json::to_value(r.display()).unwrap();
        assert!(!rows.to_string().contains(id));
        assert_eq!(rows[0]["payload"], "(IN-USER,<redacted>)");
        assert_eq!(rows[1]["payload"], expected);
        assert_eq!(rows[2]["payload"], "(in-user, Bob)");
        let mut q = query("example.test");
        for (user, payload) in [
            (id, expected),
            ("Alice", expected),
            ("Bob", "(in-user, Bob)"),
        ] {
            q.inbound_user = user;
            assert_eq!(
                r.decide_traced(&q, no_geo),
                (Route("via"), Some(("SubRules", payload)))
            );
        }
        q.inbound_user = "<redacted>";
        assert_eq!(r.decide(&q, no_geo), Miss);
    }

    fn query(host: &str) -> Query<'_> {
        Query {
            host,
            ips: &[],
            resolved: false,
            port: 443,
            udp: false,
            process: None,
            ..Default::default()
        }
    }

    fn no_geo(_: IpAddr, _: &str) -> bool {
        panic!("unexpected GEOIP lookup");
    }

    #[test]
    fn encrypted_inbound_names_match_mihomo() {
        use ConnType::*;
        let types = inbound_types("Shadowsocks/VMESS/TUIC/VLESS/ANYTLS/HYSTERIA2/TROJAN").unwrap();
        assert_eq!(
            &*types,
            &[Shadowsocks, Vmess, Tuic, Vless, Anytls, Hysteria2, Trojan]
        );
        assert!(inbound_types("SS").is_err());
    }

    #[test]
    fn udp_resume_preserves_shadowed_rules_and_counts_metadata_replays_once() {
        let lines = [
            "DOMAIN-SUFFIX,test,off",
            "DOMAIN,foo.test,disabled",
            "DOMAIN,foo.test,off",
            "DOMAIN,foo.test,off",
            "DOMAIN-KEYWORD,FOO,off",
            "IP-CIDR,192.0.2.0/24,hidden,no-resolve",
            "IP-CIDR,192.0.2.0/24,off",
            "PROCESS-NAME,other,wrong",
            "IP-CIDR,192.0.2.0/24,off",
            "IP-CIDR,192.0.2.0/26,on,no-resolve",
            "MATCH,wrong",
        ]
        .map(String::from);
        let mut state = RuleState::new(lines.len());
        state.disabled.insert(1);
        let (rules, _) = Rules::controlled(
            &lines,
            &HashMap::new(),
            &Sets::new(),
            &mut SiteIndex::new(Path::new(".")),
            state,
        )
        .unwrap();
        let mut q = query("FOO.test.");
        q.udp = true;
        let scan = |q: &Query<'_>| rules.decide_eligible(q, no_geo, |t| t != "off");
        assert_eq!(scan(&q), (Resolve, None));
        let ips = ["192.0.2.15".parse().unwrap()];
        q.ips = &ips;
        q.resolved = true;
        assert_eq!(scan(&q), (Process, None));
        q.process = Some("app");
        assert_eq!(scan(&q), (Route("on"), Some(("IPCIDR", "192.0.2.0/26"))));
        let rows = serde_json::to_value(rules.display()).unwrap();
        for (i, count) in [1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0].into_iter().enumerate() {
            assert_eq!(rows[i]["extra"]["hitCount"], count, "rule {i}");
        }
    }

    #[test]
    fn udp_resume_inside_cidr_batch_keeps_axis_across_domain_rules() {
        let r = rules(&[
            "SRC-IP-CIDR6,2001:db8::/32,off",
            "DOMAIN,wrong.test,wrong",
            "SRC-IP-CIDR6,2001:db8:1::/48,on",
            "IP-CIDR6,2001:db8:1::/48,wrong,no-resolve",
            "MATCH,off",
        ]);
        let client = ["2001:db8:1::a".parse().unwrap()];
        let q = Query {
            udp: true,
            src_ips: &client,
            ..query("x.test")
        };
        assert_eq!(r.decide_eligible(&q, no_geo, |t| t != "off").0, Route("on"));
        assert_eq!(r.decide_eligible(&q, no_geo, |t| t == "wrong").0, Miss);
        assert_eq!(r.decide(&q, no_geo), Route("off"));
    }

    #[test]
    fn switches_are_applied_before_domain_dedup_and_cidr_indexing() {
        let lines = [
            "DOMAIN,D.test,one",
            "DOMAIN,d.test,two",
            "DOMAIN-KEYWORD,word,three",
            "IP-CIDR,192.0.2.0/24,net",
            "IP-CIDR,192.0.2.0/25,narrow,no-resolve",
            "MATCH,other",
        ]
        .map(String::from);
        let mut state = RuleState::new(lines.len());
        state.disabled.extend([0, 2, 3]);
        let (r, _) = Rules::controlled(
            &lines,
            &HashMap::new(),
            &Sets::new(),
            &mut SiteIndex::new(Path::new(".")),
            state,
        )
        .unwrap();
        assert_eq!(r.decide(&query("d.test"), no_geo), Route("two"));
        assert_eq!(r.decide(&query("word.test"), no_geo), Route("other"));
        let ips = ["192.0.2.55".parse().unwrap()];
        let mut q = query("");
        q.ips = &ips;
        assert_eq!(r.decide(&q, no_geo), Route("narrow"));
        let rows = serde_json::to_value(r.display()).unwrap();
        assert_eq!(rows[0]["payload"], "d.test");
        assert_eq!(rows[0]["extra"]["disabled"], true);
        assert_eq!(rows[0]["extra"]["hitCount"], 0);
        assert_eq!(rows[1]["extra"]["hitCount"], 1);
        assert_eq!(rows[4]["extra"]["hitCount"], 1);
    }

    #[test]
    fn metadata_replays_count_only_the_final_decision() {
        let r = rules(&["IP-CIDR,192.0.2.0/24,a", "MATCH,b"]);
        let mut q = query("test.local");
        assert_eq!(r.decide(&q, no_geo), Resolve);
        q.resolved = true;
        assert_eq!(r.decide(&q, no_geo), Route("b"));
        let rows = serde_json::to_value(r.display()).unwrap();
        assert_eq!(rows[0]["extra"]["hitCount"], 0);
        assert_eq!(rows[1]["extra"]["hitCount"], 1);
    }

    #[test]
    fn only_an_unconditional_final_action_can_be_prepared() {
        assert_eq!(
            rules(&["DOMAIN,a.example,one", "MATCH,two"]).default_target(),
            Some("two")
        );
        assert_eq!(rules(&["DOMAIN,a.example,one"]).default_target(), None);
        assert_eq!(rules(&[]).default_target(), None);
    }

    #[test]
    fn domain_precedence_and_boundaries() {
        let r = rules(&[
            "DOMAIN,ExAmPle.Org.,精确",
            "DOMAIN-KEYWORD,FOO,keyword",
            "DOMAIN-SUFFIX,example.org,tree",
            "DOMAIN-SUFFIX,example.org,later",
            "DOMAIN-SUFFIX,x.example.org,later",
            "DOMAIN,x.example.org,later",
            "DOMAIN-KEYWORD,oo,later",
            "MATCH,tree",
        ]);
        assert_eq!(r.len(), 8);
        assert_eq!(
            r.targets().collect::<Vec<_>>(),
            ["精确", "keyword", "tree", "later"]
        );
        for (name, route) in [
            ("EXAMPLE.org.", "精确"),
            ("x.example.org", "tree"),
            ("Foo.example.org", "keyword"),
            ("fOO", "keyword"),
            ("look.example.org", "tree"),
            ("LOOK.invalid", "later"),
        ] {
            assert_eq!(r.decide(&query(name), no_geo), Route(route));
        }
        let r = rules(&["DOMAIN-SUFFIX,example.net,ok", "DOMAIN,example.com,ok"]);
        for host in ["xexample.net", "example.net.other", "test.example.com", ""] {
            assert_eq!(r.decide(&query(host), no_geo), Miss);
        }
        assert_eq!(rules(&[]).decide(&query("test.invalid"), no_geo), Miss);
    }

    #[test]
    fn ordered_metadata_requests_do_not_skip_process_or_early_domains() {
        let r = rules(&[
            "DOMAIN,early.test,domain",
            "PROCESS-NAME,Example.EXE,app",
            "IP-CIDR,192.0.2.0/24,ip",
            "DOMAIN-SUFFIX,test,last",
        ]);
        let mut q = query("early.test");
        assert_eq!(r.decide(&q, no_geo), Route("domain"));
        q.host = "late.test";
        assert_eq!(r.decide(&q, no_geo), Process);
        for p in [r"C:\Tools\Example.exe", "/bin/example.exe", "example.exe"] {
            q.process = Some(p);
            assert_eq!(r.decide(&q, no_geo), Route("app"));
        }
        q.process = Some("");
        assert_eq!(r.decide(&q, no_geo), Resolve);
        q.resolved = true;
        assert_eq!(r.decide(&q, no_geo), Route("last"));
        let ips = ["192.0.2.1".parse().unwrap()];
        q.ips = &ips;
        assert_eq!(r.decide(&q, no_geo), Route("ip"));
    }

    #[test]
    fn address_index_preserves_source_order_and_inclusive_endpoints() {
        let r = rules(&[
            "IP-CIDR6,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128,max6,no-resolve",
            "IP-CIDR,255.255.255.255/32,max4,no-resolve",
            "IP-CIDR,192.0.2.128/25,upper,no-resolve",
            "IP-CIDR,192.0.2.0/24,all,no-resolve",
            "IP-CIDR,192.0.2.1/32,later,no-resolve",
            "IP-CIDR,0.0.0.0/0,v4,no-resolve",
            "IP-CIDR6,::/0,v6,no-resolve",
        ]);
        let mut q = query("unknown.test");
        assert_eq!(r.decide(&q, no_geo), Miss);
        for (ip, dest) in [
            ("0.0.0.0", "v4"),
            ("255.255.255.255", "max4"),
            ("::", "v6"),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "max6"),
            ("192.0.2.0", "all"),
            ("192.0.2.1", "all"),
            ("192.0.2.127", "all"),
            ("192.0.2.128", "upper"),
            ("192.0.2.255", "upper"),
            ("192.0.3.0", "v4"),
        ] {
            let ips = [ip.parse().unwrap()];
            let q = Query { ips: &ips, ..q };
            assert_eq!(r.decide(&q, no_geo), Route(dest));
        }
        let ips = [
            "192.0.2.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "192.0.2.128".parse().unwrap(),
        ];
        q.ips = &ips;
        assert_eq!(r.decide(&q, no_geo), Route("upper"));
    }

    #[test]
    fn logical_short_circuit_requests_only_reached_metadata() {
        let r = rules(&[
            "AND,((NETWORK,UDP),(DST-PORT,443/8000-8010),(IP-CIDR,192.0.2.0/24)),block",
            "OR,((NETWORK,TCP),(DST-PORT,53),(PROCESS-NAME,helper)),bypass",
            "AND,((NETWORK,UDP),(NOT,((GEOIP,xy)))),foreign",
            "MATCH,last",
        ]);
        let mut q = query("new.test");
        assert_eq!(r.decide(&q, no_geo), Route("bypass"));
        q.udp = true;
        q.port = 53;
        assert_eq!(r.decide(&q, no_geo), Route("bypass"));
        q.port = 8010;
        assert_eq!(r.decide(&q, no_geo), Resolve);
        q.port = 8011;
        assert_eq!(r.decide(&q, no_geo), Process);
        q.process = Some("unknown");
        assert_eq!(r.decide(&q, no_geo), Resolve);
        let ips = ["2001:db8::1".parse().unwrap(), "192.0.2.7".parse().unwrap()];
        q.ips = &ips;
        assert_eq!(
            r.decide(&q, |ip, country| ip == ips[1] && country == "XY"),
            Route("last")
        );
        assert_eq!(r.decide(&q, |_, _| false), Route("foreign"));
        q.port = 443;
        assert_eq!(r.decide(&q, no_geo), Route("block"));
    }

    #[test]
    fn no_resolve_can_be_inherited_or_set_on_one_leaf() {
        let r = rules(&[
            "AND,((NETWORK,TCP),(GEOIP,XX)),country,no-resolve",
            "OR,((IP-CIDR,192.0.2.0/24,no-resolve),(DOMAIN,x.test)),local",
            "GEOIP,YY,other,no-resolve",
            "MATCH,fallback",
        ]);
        assert_eq!(r.decide(&query("x.test"), no_geo), Route("local"));
        assert_eq!(r.decide(&query("y.test"), no_geo), Route("fallback"));
        let ips = ["192.0.2.7".parse().unwrap()];
        let q = Query {
            ips: &ips,
            ..query("")
        };
        assert_eq!(r.decide(&q, |_, c| c == "XX"), Route("country"));
        assert_eq!(r.decide(&q, |_, _| false), Route("local"));
    }

    #[test]
    fn dns_replay_never_backfills_earlier_no_resolve_rules() {
        let ips = ["192.0.2.7".parse().unwrap()];
        let mut q = query("name.test");
        let r = rules(&[
            "IP-CIDR,192.0.2.0/24,early,no-resolve",
            "DOMAIN,skip.test,skip",
            "IP-CIDR,203.0.113.0/24,other",
            "IP-CIDR,192.0.2.0/24,late,no-resolve",
        ]);
        assert_eq!(r.decide(&query("skip.test"), no_geo), Route("skip"));
        assert_eq!(r.decide(&q, no_geo), Resolve);
        q.ips = &ips;
        assert_eq!(r.decide(&q, no_geo), Route("early"));
        q.resolved = true;
        assert_eq!(r.decide(&q, no_geo), Route("late"));
        let r = rules(&[
            "AND,((NETWORK,UDP),(GEOIP,XX)),short-circuited",
            "OR,((GEOIP,XX,no-resolve),(IP-CIDR,203.0.113.0/24)),wrong",
            "AND,((DOMAIN,name.test),(IP-CIDR,192.0.2.7/32,no-resolve)),correct",
        ]);
        assert_eq!(r.decide(&query("name.test"), no_geo), Resolve);
        assert_eq!(r.decide(&q, no_geo), Route("correct"));
    }

    #[test]
    fn source_and_destination_indices_preserve_priority_without_dns_backfill() {
        let src = ["192.0.2.12".parse().unwrap()];
        let dst = ["203.0.113.5".parse().unwrap()];
        let mut q = Query {
            src_ips: &src,
            src_port: 52000,
            ..query("api.test")
        };
        let r = rules(&[
            "IP-CIDR,203.0.113.0/24,not-yet,no-resolve",
            "SRC-IP-CIDR,192.0.2.128/25,later",
            "DOMAIN,early.test,domain",
            "IP-CIDR,192.0.2.0/24,local,src,no-resolve",
            "IP-CIDR,0.0.0.0/0,destination",
        ]);
        assert_eq!(
            r.decide_traced(&q, no_geo),
            (Route("local"), Some(("SrcIPCIDR", "192.0.2.0/24")))
        );
        q.host = "early.test";
        assert_eq!(r.decide(&q, no_geo), Route("domain"));
        q.host = "api.test";
        q.src_ips = &[];
        assert_eq!(r.decide(&q, no_geo), Resolve);
        q.resolved = true;
        q.ips = &dst;
        assert_eq!(r.decide(&q, no_geo), Route("destination"));
        q.resolved = false;
        assert_eq!(r.decide(&q, no_geo), Route("not-yet"));
        let src6 = ["2001:db8::5".parse().unwrap()];
        q.src_ips = &src6;
        let v6 = rules(&["SRC-IP-CIDR6,2001:db8::/32,src6", "MATCH,last"]);
        assert_eq!(v6.decide(&q, no_geo), Route("src6"));
    }

    #[test]
    fn source_rules_never_infer_a_missing_tuple_from_a_dns_upstream() {
        let ips = ["192.0.2.1".parse().unwrap()];
        let mut q = Query {
            ips: &ips,
            port: 53,
            process: Some(""),
            inbound: Some(ConnType::Inner),
            ..Default::default()
        };
        let r = rules(&[
            "SRC-IP-CIDR,0.0.0.0/0,client",
            "SRC-PORT,0-65535,port",
            "SRC-GEOIP,ZZ,geo",
            "PROCESS-NAME-WILDCARD,*,process",
            "PROCESS-PATH-REGEX,.*,path",
            "UID,0-65535,user",
            "AND,((IN-TYPE,INNER),(DST-PORT,53)),upstream",
        ]);
        assert_eq!(r.decide(&q, no_geo), Route("upstream"));
        q.src_ips = &ips;
        assert_eq!(r.decide(&q, no_geo), Route("client"));
        let r = rules(&["GEOIP,ZZ,geo,src", "MATCH,fallback"]);
        assert!(r.needs_geoip());
        assert_eq!(
            r.decide_traced(&q, |ip, country| ip == ips[0] && country == "ZZ"),
            (Route("geo"), Some(("SrcGeoIP", "ZZ")))
        );
        let lan = rules(&["SRC-GEOIP,LAN,local"]);
        assert!(!lan.needs_geoip());
        let local = ["fd00::1".parse().unwrap()];
        q.src_ips = &local;
        assert_eq!(lan.decide(&q, no_geo), Route("local"));
    }

    #[test]
    fn suffix_masks_low_bits_and_respects_ip_families() {
        let src = ["192.0.2.7".parse().unwrap()];
        let dst = ["192.0.2.8".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        let mut q = Query {
            src_ips: &src,
            ..query("dest.test")
        };
        let r = rules(&[
            "SRC-IP-SUFFIX,::7/8,wrong-family",
            "IP-SUFFIX,0.0.0.7/8,source,src",
            "IP-SUFFIX,0.0.0.7/8,wrong-address",
            "IP-SUFFIX,::7/16,v6",
        ]);
        assert_eq!(
            r.decide_traced(&q, no_geo),
            (Route("source"), Some(("SrcIPSuffix", "0.0.0.7/8")))
        );
        q.src_ips = &[];
        assert_eq!(r.decide(&q, no_geo), Resolve);
        q.ips = &dst;
        q.resolved = true;
        assert_eq!(r.decide(&q, no_geo), Route("v6"));
        assert_eq!(
            rules(&["IP-SUFFIX,2001:db8::7/128,all"]).decide(&q, no_geo),
            Route("all")
        );
        assert_eq!(
            rules(&["IP-SUFFIX,0.0.0.0/0,any"]).decide(&q, no_geo),
            Route("any")
        );
    }

    #[test]
    fn source_classical_provider_swaps_tuples_and_never_requests_resolution() {
        let mut sites = SiteIndex::new(Path::new("."));
        let c = Rules::classical(
            ["AND,((IP-CIDR,192.0.2.0/24),(DST-PORT,5000-6000),(SRC-PORT,443))"].into_iter(),
            &mut sites,
        )
        .unwrap();
        let sets = Sets::from([
            (
                "c".into(),
                Arc::new(RuleSet {
                    len: 1,
                    data: SetData::Classical(Box::new(c)),
                }),
            ),
            (
                "v4".into(),
                Arc::new(RuleSet {
                    len: 1,
                    data: SetData::Ips {
                        v4: Box::new([(0xc0000200, 0xc00002ff)]),
                        v6: Box::default(),
                    },
                }),
            ),
        ]);
        let r = Rules::with_sets(
            &[
                "RULE-SET,c,first,no-resolve,src".into(),
                "RULE-SET,v4,second,src".into(),
                "DOMAIN,known.test,domain".into(),
            ],
            &sets,
            &mut sites,
        )
        .unwrap();
        let ips = ["192.0.2.77".parse().unwrap()];
        let mut q = Query {
            src_ips: &ips,
            src_port: 5400,
            ..query("known.test")
        };
        assert_eq!(r.decide(&q, no_geo), Route("first"));
        q.src_port = 6300;
        assert_eq!(r.decide(&q, no_geo), Route("second"));
        q.src_ips = &[];
        assert_eq!(r.decide(&q, no_geo), Route("domain"));
    }

    #[test]
    fn logic_rows_and_connection_traces_share_mihomo_payloads() {
        let r = rules(&[
            "DOMAIN,first.test,first",
            "AND,((NETWORK,TCP),(OR,((DOMAIN-SUFFIX,X.TEST),(NOT,((GEOIP,cn,no-resolve)))))),nested",
            "NOT,((IP-CIDR,192.0.2.0/24,src,no-resolve)),other",
            "DOMAIN,last.test,last",
        ]);
        let expected = "((Network,TCP) && (OR,((DomainSuffix,x.test) || (NOT,(!(GeoIP,CN))))))";
        let rows = serde_json::to_value(r.display()).unwrap();
        assert_eq!(rows[0]["payload"], "first.test");
        assert_eq!(rows[1]["payload"], expected);
        assert_eq!(rows[2]["payload"], "(!(SrcIPCIDR,192.0.2.0/24))");
        assert_eq!(rows[3]["payload"], "last.test");
        assert_eq!(
            r.decide_traced(&query("sub.x.test"), no_geo),
            (Route("nested"), Some(("AND", expected)))
        );
    }

    #[test]
    fn range_lists_regex_commas_and_globs_keep_their_payloads() {
        let r = rules(&[
            r"AND,((SRC-PORT,5000-5999/5200,8443),(DST-PORT,80,443/7000-7010),(IN-TYPE,HTTP/SOCKS5),(DOMAIN-REGEX,^api[0-9]{1,3}\.test$)),first",
            r"DOMAIN-REGEX,^(?!bad)[a-z]{3,6}\.test$,regex",
            "DOMAIN-WILDCARD,*.test,wildcard",
            "MATCH,last",
        ]);
        let mut q = Query {
            src_port: 5999,
            inbound: Some(ConnType::Https),
            ..query("api123.test")
        };
        assert_eq!(r.decide(&q, no_geo), Route("first"));
        q.src_port = 8443;
        q.port = 7010;
        assert_eq!(r.decide(&q, no_geo), Route("first"));
        q.port = 7011;
        assert_eq!(r.decide(&q, no_geo), Route("wildcard"));
        q.host = "GOOD.test.";
        assert_eq!(
            r.decide_traced(&q, no_geo),
            (
                Route("regex"),
                Some(("DomainRegex", r"^(?!bad)[a-z]{3,6}\.test$"))
            )
        );
        q.host = "bad.test";
        assert_eq!(r.decide(&q, no_geo), Route("wildcard"));
        q.host = "nested.bad.test";
        assert_eq!(r.decide(&q, no_geo), Route("wildcard"));
        let records = serde_json::to_value(r.display()).unwrap();
        assert_eq!(
            records[0]["payload"],
            r"((SrcPort,5000-5999/5200,8443) && (DstPort,80,443/7000-7010) && (InType,HTTP/SOCKS5) && (DomainRegex,^api[0-9]{1,3}\.test$))"
        );
        assert_eq!(records[1]["payload"], r"^(?!bad)[a-z]{3,6}\.test$");
        assert_eq!(records[2]["type"], "DomainWildcard");
        assert_eq!(
            rules(&["DOMAIN-WILDCARD,?.test,single"]).decide(&query("a.test"), no_geo),
            Route("single")
        );
        assert_eq!(
            rules(&["DOMAIN-WILDCARD,?.test,single"]).decide(&query("ab.test"), no_geo),
            Miss
        );
        assert!(domain_glob(b"AB*xy*?.test", b"abc.xyxy.z.test"));
        assert!(domain_glob(b"a**b.test", b"ab.test"));
        assert!(!domain_glob(b"*.test", b"test"));
        assert!(!domain_glob(b"*.test", b"a.test.bad"));
    }

    #[test]
    fn process_rules_share_one_lazy_lookup_and_do_not_match_empty_metadata() {
        let r = rules(&[
            "AND,((IN-TYPE,TUN),(PROCESS-PATH-WILDCARD,*/Tools/agent?),(UID,500-599/700)),path",
            r"PROCESS-NAME-REGEX,^helper[0-9]{1,2}$,helper",
            "PROCESS-NAME-WILDCARD,task*,task",
            "PROCESS-PATH,/bin/curl,exact",
            "MATCH,last",
        ]);
        let mut q = Query {
            inbound: Some(ConnType::Tun),
            ..query("x")
        };
        assert_eq!(r.decide(&q, no_geo), Process);
        q.process = Some("helper11");
        q.process_path = "/Applications/Tools/Agent1";
        q.uid = Some(501);
        assert_eq!(r.decide(&q, no_geo), Route("path"));
        q.uid = Some(600);
        assert_eq!(r.decide(&q, no_geo), Route("helper"));
        q.process = Some("Task runner");
        assert_eq!(r.decide(&q, no_geo), Route("task"));
        q.process = Some("curl");
        q.process_path = "/bin/curl";
        assert_eq!(r.decide(&q, no_geo), Route("exact"));
        q.process = Some("");
        q.process_path = "";
        q.uid = None;
        assert_eq!(r.decide(&q, no_geo), Route("last"));
    }

    #[test]
    fn inbound_identity_and_listener_port_are_distinct_from_client_and_destination() {
        let r = rules(&[
            "AND,((IN-NAME,work),(IN-USER,Alice),(IN-PORT,8080,9000-9010/9050)),named",
            "IN-USER,alice,lowercase",
            "IN-NAME,home,personal",
            "IN-PORT,0-65535,listener",
            "MATCH,unknown",
        ]);
        let mut q = Query {
            src_port: 8080,
            port: 9050,
            ..query("test")
        };
        assert_eq!(r.decide(&q, no_geo), Route("unknown"));
        q.inbound_name = "work";
        q.inbound_user = "Alice";
        q.inbound_port = 9011;
        assert_eq!(
            r.decide_traced(&q, no_geo),
            (Route("listener"), Some(("InPort", "0-65535")))
        );
        q.inbound_port = 9010;
        assert_eq!(r.decide(&q, no_geo), Route("named"));
        q.inbound_user = "alice";
        assert_eq!(
            r.decide_traced(&q, no_geo),
            (Route("lowercase"), Some(("InUser", "alice")))
        );
        q.inbound_user = "";
        q.inbound_name = "home";
        assert_eq!(
            r.decide_traced(&q, no_geo),
            (Route("personal"), Some(("InName", "home")))
        );
    }

    #[test]
    fn reject_bad_subscriptions_without_echoing_their_contents() {
        for bad in [
            "DOMAIN,.,private",
            "AND,(),private",
            "AND,((NETWORK,TCP),private",
            "OR,((DOMAIN,x),),private",
            "NOT,((NETWORK,TCP),(NETWORK,UDP)),private",
            "NETWORK,other,private",
            "DST-PORT,456-123,private",
            "DST-PORT,65536,private",
            "SRC-PORT,50-10,private",
            "SRC-PORT,5//6,private",
            "SRC-IP-CIDR6,10.0.0.0/8,private",
            "SRC-IP-SUFFIX,::1/129,private",
            "DOMAIN-REGEX,[,private",
            "SRC-GEOIP,CN,private,typo",
            "IN-TYPE,unknown,private",
            "UID,4294967296,private",
            "IP-CIDR,192.0.2.0/33,private",
            "IP-CIDR6,192.0.2.0/24,private",
            "UNKNOWN,x,private",
            "MATCH,private,extra",
            "DOMAIN,x,private,no-resolve",
        ] {
            let e = Rules::compile(&["MATCH,ok".into(), bad.into()])
                .err()
                .unwrap();
            assert!(e.contains("rule 2") && !e.contains("private"));
        }
        let deep = format!(
            "AND,{}NETWORK,TCP{},private",
            "(".repeat(65),
            ")".repeat(65)
        );
        assert!(Rules::compile(&[deep]).is_err());
    }
}
