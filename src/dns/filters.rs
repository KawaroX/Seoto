use super::{Dns, Skipper, SkipperMode};
use crate::rules::{Rules, SetData, SiteIndex};
use anyhow::{Context, Result, bail, ensure};
use meow_dns::{DomainMatcher, SkipperAction, SkipperRule};
use std::sync::Arc;

pub(super) enum Group<'a> {
    Sites(&'a str),
    Providers(&'a str),
}

pub(super) fn group(s: &str) -> Option<Group<'_>> {
    let (prefix, names) = s.split_once(':')?;
    if prefix.eq_ignore_ascii_case("geosite") {
        Some(Group::Sites(names))
    } else if prefix.eq_ignore_ascii_case("rule-set") {
        Some(Group::Providers(names))
    } else {
        None
    }
}

pub(super) fn site(sites: &mut SiteIndex<'_>, name: &str) -> Result<DomainMatcher> {
    let name = name.trim();
    let (name, invert) = name.strip_prefix('!').map_or((name, false), |s| (s, true));
    let matcher = sites.matcher(name).map_err(anyhow::Error::msg)?;
    if invert {
        Ok(Arc::new(move |host| !host.is_empty() && !matcher(host)))
    } else {
        Ok(matcher)
    }
}

impl Dns {
    pub(crate) fn has_geosite_policy(&self) -> bool {
        self.enable
            && ((!self.fallback.is_empty() && !self.fallback_filter.geosite.is_empty())
                || self.nameserver_policy.keys().any(|key| match group(key) {
                    Some(Group::Sites(_)) => true,
                    Some(Group::Providers(names)) => names.split(',').any(|name| {
                        self.sets
                            .get(name.trim())
                            .is_some_and(|set| set.uses_sites())
                    }),
                    None => false,
                }))
    }

    pub(crate) fn policy_providers(&self) -> std::collections::BTreeSet<&str> {
        self.nameserver_policy
            .keys()
            .filter_map(|key| match group(key) {
                Some(Group::Providers(names)) if self.enable => Some(names),
                _ => None,
            })
            .flat_map(|names| names.split(',').map(str::trim))
            .collect()
    }

    pub(super) fn domain_matchers(
        &self,
        group: Group<'_>,
        sites: &mut SiteIndex<'_>,
    ) -> Result<Vec<DomainMatcher>> {
        match group {
            Group::Sites(names) => names.split(',').map(|name| site(sites, name)).collect(),
            Group::Providers(names) => names
                .split(',')
                .map(|name| {
                    let set = self
                        .sets
                        .get(name.trim())
                        .context("unknown DNS rule provider")?
                        .clone();
                    ensure!(
                        !matches!(set.data, SetData::Ips { .. }),
                        "DNS requires a domain or classical rule provider"
                    );
                    let matcher: DomainMatcher = Arc::new(move |host| set.domain_hit(host));
                    Ok(matcher)
                })
                .collect(),
        }
    }

    pub(super) fn skipper(&self, sites: &mut SiteIndex<'_>) -> Result<Skipper> {
        let mode = match self.fake_ip_filter_mode.as_deref().unwrap_or("blacklist") {
            "blacklist" => SkipperMode::BlackList,
            "whitelist" => SkipperMode::WhiteList,
            "rule" => {
                let rules = Rules::with_sets(&self.fake_ip_filter, &self.sets, sites)
                    .map_err(anyhow::Error::msg)?;
                rules.validate_fake_ip().map_err(anyhow::Error::msg)?;
                // The skipper defaults to fake IP. Use one indexed decision
                // for the list rather than testing one closure per rule.
                return Ok(Skipper::from_rules(vec![SkipperRule {
                    matcher: Arc::new(move |host| {
                        rules
                            .domain_target(host)
                            .is_some_and(|action| action.eq_ignore_ascii_case("real-ip"))
                    }),
                    action: SkipperAction::RealIp,
                }]));
            }
            _ => bail!("unsupported fake-ip-filter-mode"),
        };
        if !self
            .fake_ip_filter
            .iter()
            .any(|name| group(name.trim()).is_some())
        {
            return Ok(Skipper::new(&self.fake_ip_filter, mode));
        }
        let mut plain = Vec::new();
        let mut extra = Vec::new();
        for name in &self.fake_ip_filter {
            if let Some(group) = group(name.trim()) {
                extra.extend(self.domain_matchers(group, sites)?);
            } else {
                plain.push(name.clone());
            }
        }
        Ok(Skipper::with_matchers(&plain, mode, extra))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleSet;
    use std::path::Path;

    fn setup(filters: &[&str]) -> Dns {
        Dns {
            fake_ip_filter_mode: Some("rule".into()),
            fake_ip_filter: filters.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn fake_rules_use_first_domain_hit_and_default_to_synthesis() {
        let mut sites = SiteIndex::new(Path::new("."));
        let d = setup(&[
            "DOMAIN,exact.example.test,FAKE-IP",
            "DOMAIN-SUFFIX,example.test,real-ip",
            "DOMAIN-KEYWORD,needle,fake-ip",
            "DOMAIN-WILDCARD,*.wild.test,real-ip",
            r"DOMAIN-REGEX,^foo[1-9]\.test$,real-ip",
        ]);
        let skip = d.skipper(&mut sites).unwrap();
        for domain in [
            "one.example.test",
            "a.wild.test",
            "sub.a.wild.test",
            "foo4.test",
            "EXAMPLE.TEST.",
        ] {
            assert!(skip.should_skip(domain), "{domain}");
        }
        for domain in [
            "exact.example.test",
            "needle.wild.test",
            "foo.test",
            "wild.test",
        ] {
            assert!(!skip.should_skip(domain), "{domain}");
        }
        let d = setup(&["MATCH,real-ip", "DOMAIN,first.test,fake-ip"]);
        assert!(d.skipper(&mut sites).unwrap().should_skip("first.test"));
    }

    #[test]
    fn classical_dns_predicates_do_not_evaluate_ip_or_process_conditions() {
        let mut sites = SiteIndex::new(Path::new("."));
        let rules = Rules::classical(
            [
                "IP-CIDR,0.0.0.0/0",
                "PROCESS-NAME,seoto",
                "DOMAIN-KEYWORD,special",
                "DOMAIN-SUFFIX,provider.test",
                "NETWORK,TCP",
            ]
            .into_iter(),
            &mut sites,
        )
        .unwrap();
        let mut d = setup(&["RULE-SET,domain-list,real-ip", "MATCH,fake-ip"]);
        d.sets.insert(
            "domain-list".into(),
            Arc::new(RuleSet {
                len: 5,
                data: SetData::Classical(Box::new(rules)),
            }),
        );
        let skip = d.skipper(&mut sites).unwrap();
        assert!(skip.should_skip("x.provider.test"));
        assert!(skip.should_skip("special.test"));
        assert!(!skip.should_skip("other.test"));
    }

    #[test]
    fn fake_filters_reject_invalid_actions_unknown_providers_and_address_rules() {
        let mut sites = SiteIndex::new(Path::new("."));
        for row in [
            "DOMAIN,a.test,DIRECT",
            "MATCH,PASS-RULE",
            "RULE-SET,absent,real-ip",
            "PROCESS-NAME,seoto,fake-ip",
            "IP-CIDR,0.0.0.0/0,real-ip",
            "GEOSITE,missing,real-ip",
        ] {
            assert!(setup(&[row]).skipper(&mut sites).is_err(), "{row}");
        }
        let mut d = setup(&["RULE-SET,ip,real-ip"]);
        d.sets.insert(
            "ip".into(),
            Arc::new(RuleSet {
                len: 1,
                data: SetData::Ips {
                    v4: Box::default(),
                    v6: Box::default(),
                },
            }),
        );
        assert!(d.skipper(&mut sites).is_err());
        d.fake_ip_filter_mode = Some("blacklist".into());
        d.fake_ip_filter = vec!["rule-set:ip".into()];
        assert!(d.skipper(&mut sites).is_err());
    }
}
