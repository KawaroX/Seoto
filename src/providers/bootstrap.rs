//! A download can depend on static outbounds, groups and already loaded
//! providers. Build the reachable graph only, without publishing it globally
//! or starting health checks. Its registry owns named dialer-proxy links.
use super::{Catalog, expand_groups};
use crate::{
    Engine,
    dns::Dns,
    outbound::EchDns,
    proxies::{self, Graph, Group},
};
use anyhow::{Context, Result, ensure};
use meow_dns::Resolver;
use serde_json::Value;
use smol_str::SmolStr;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

pub(super) struct Candidates<'a> {
    pub nodes: &'a [Value],
    pub groups: &'a [Group],
    pub catalog: &'a Catalog,
    pub static_count: usize,
    pub fingerprint: Option<&'a str>,
    pub old: Option<&'a Engine>,
}

pub(super) struct Plan {
    nodes: Vec<Value>,
    groups: Vec<Group>,
    choices: Vec<(SmolStr, String)>,
    pub name: SmolStr,
}

impl Candidates<'_> {
    fn choice(&self, name: &str) -> Option<String> {
        let proxy = self.old?.map.get(name)?;
        proxy.selection()?.fixed().or_else(|| proxy.current())
    }

    pub fn plan(&self, target: &str) -> Result<Option<Plan>> {
        let mut name = SmolStr::new(target);
        // The automatically generated GLOBAL selector defaults to DIRECT.
        // It cannot be used for implicit direct bootstrap.
        if target == "GLOBAL" && !self.groups.iter().any(|g| g.name == target) {
            name = self
                .choice(target)
                .context("no selected GLOBAL download proxy")?
                .into();
        }
        let mut todo = vec![name.clone()];
        let mut seen = HashSet::new();
        let mut nodes = HashMap::with_capacity(self.nodes.len());
        let mut groups = HashMap::with_capacity(self.groups.len());
        for node in self.nodes {
            let id = node["name"].as_str().context("missing proxy name")?;
            ensure!(
                nodes.insert(id, node).is_none(),
                "duplicate provider proxy dependency"
            );
        }
        for group in self.groups {
            let id = group.name.as_str();
            ensure!(
                !nodes.contains_key(id) && groups.insert(id, group).is_none(),
                "ambiguous provider group dependency"
            );
        }
        let mut plan = Plan {
            nodes: vec![],
            groups: vec![],
            choices: vec![],
            name,
        };
        while let Some(id) = todo.pop() {
            if !seen.insert(id.clone())
                || matches!(id.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP")
            {
                continue;
            }
            if let Some(&node) = nodes.get(id.as_str()) {
                if let Some(via) = node["dialer-proxy"].as_str().filter(|s| !s.is_empty()) {
                    todo.push(via.into());
                }
                plan.nodes.push(node.clone());
                continue;
            }
            let Some(mut group) = groups.get(id.as_str()).copied().cloned() else {
                // A pending provider may still supply this member.
                return Ok(None);
            };
            group
                .sources
                .providers
                .retain(|n| self.catalog.proxies.contains_key(n));
            expand_groups(
                std::slice::from_mut(&mut group),
                self.nodes,
                self.catalog,
                self.static_count,
            )?;
            if group.proxies.is_empty() {
                return Ok(None);
            }
            if let Some(chosen) = self.choice(&id) {
                if !group.proxies.iter().any(|n| n.as_str() == chosen.as_str()) {
                    return Ok(None);
                }
                plan.choices.push((id.clone(), chosen));
            }
            todo.extend(group.proxies.iter().cloned());
            plan.groups.push(group);
        }
        Ok(Some(plan))
    }
}

impl Plan {
    pub async fn build(
        self,
        resolver: Arc<Resolver>,
        dns: &Dns,
        fingerprint: Option<&str>,
    ) -> Result<Graph> {
        let ech = EchDns::new(resolver.clone(), &dns.proxy_server_nameserver)?;
        let graph = proxies::build(
            self.nodes,
            self.groups,
            fingerprint,
            &ech,
            meow_dns::new_resolver_slot(resolver),
            meow_common::DirectPolicyCell::default(),
            None,
        )?;
        for (name, member) in self.choices {
            if let Some(selection) = graph.map[&name].selection() {
                selection
                    .set(&member)
                    .await
                    .context("cannot restore provider proxy selection")?;
            }
        }
        Ok(graph)
    }
}
