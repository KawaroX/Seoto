//! Static overrides share one immutable trie across all resolver pools.
use anyhow::{Result, bail, ensure};
use indexmap::IndexMap;
use meow_common::is_valid_host;
use meow_dns::HostEntry;
use meow_trie::DomainTrie;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc};

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum Value {
    One(String),
    List(Vec<String>),
}

pub(crate) type Hosts = IndexMap<String, Value>;

pub(super) fn compile(entries: &Hosts) -> Result<Arc<DomainTrie<HostEntry>>> {
    let mut trie = DomainTrie::new();
    let mut aliases = Vec::new();
    for (pattern, value) in entries {
        let pattern = pattern.trim();
        let key = pattern.strip_suffix('.').unwrap_or(pattern);
        ensure!(
            !key.is_empty() && !key.contains("..") && !key.chars().any(char::is_whitespace),
            "invalid hosts pattern"
        );
        let values = match value {
            Value::One(single) => std::slice::from_ref(single),
            Value::List(list) => list.as_slice(),
        };
        ensure!(!values.is_empty(), "empty hosts address list");
        let entry = if let [one] = values {
            let name = one.trim();
            match name.parse::<IpAddr>() {
                Ok(ip) => HostEntry::Addresses(vec![ip]),
                Err(_) => {
                    ensure!(
                        is_valid_host(name) && meow_common::metadata_ip_literal(name).is_none(),
                        "invalid hosts alias"
                    );
                    let alias = name.trim_end_matches('.').to_ascii_lowercase();
                    aliases.push(alias.clone());
                    HostEntry::Alias(alias.into())
                }
            }
        } else {
            let group = values
                .iter()
                .map(|ip| ip.trim().parse::<IpAddr>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| anyhow::anyhow!("hosts list requires only IP addresses"))?;
            HostEntry::Addresses(group)
        };
        ensure!(trie.insert_overwrite(key, entry), "invalid hosts pattern");
    }
    // Resolve through the same wildcard matcher used on demand. An upstream
    // name is a valid terminus, but a self-matching wildcard is a cycle.
    trie.seal();
    for alias in aliases {
        let mut target = alias.as_str();
        for hops in 1..=64 {
            if hops == 64 {
                bail!("hosts alias cycle or excessive depth");
            }
            let Some(HostEntry::Alias(next)) = trie.search(target) else {
                break;
            };
            target = next.as_str();
        }
    }
    Ok(Arc::new(trie))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_follow_the_full_wildcard_precedence() {
        let entries: Hosts = serde_saphyr::from_str(
            "'+.local.test': 192.0.2.1\n'*.local.test': 192.0.2.2\nexact.local.test: [192.0.2.3, '2001:db8::5']\nvia.test: ExAct.LOCAL.test.").unwrap();
        let trie = compile(&entries).unwrap();
        let r = meow_dns::Resolver::new_system(trie, true, true);
        assert_eq!(
            r.lookup_hosts_ip("local.test"),
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(
            r.lookup_hosts_ip("name.local.test"),
            Some("192.0.2.2".parse().unwrap())
        );
        assert_eq!(
            r.lookup_hosts_ip("a.b.local.test"),
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(r.lookup_hosts_all("via.test").unwrap().len(), 2);
    }

    #[test]
    fn invalid_entries_and_wildcard_cycles_are_rejected() {
        for yaml in [
            "a.test: b.test\nb.test: a.test",
            "'+.test': a.test",
            "a.test: []",
            "a.test: [192.0.2.1, alias.test]",
            "a.test: 999.0.0.1",
            "bad..test: 192.0.2.2",
        ] {
            assert!(
                compile(&serde_saphyr::from_str(yaml).unwrap()).is_err(),
                "{yaml}"
            );
        }
    }
}
