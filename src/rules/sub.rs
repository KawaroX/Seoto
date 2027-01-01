//! Conditional calls share the current query and DNS visibility. The caller
//! continues immediately after the call when its child has no matching rule.
use super::{Predicate, Rules, Sets, SiteIndex, SubRules, fields, parse, unwrap_group};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const MAX_DEPTH: u8 = 32;

pub(super) struct Call {
    pub name: Box<str>,
    pub condition: Predicate,
    pub block: Arc<Rules>,
}

pub(super) struct Reference<'a> {
    pub name: &'a str,
    pub condition: Option<&'a str>,
    pub fallback: Option<&'a str>,
}

pub(super) fn is_call(line: &str) -> bool {
    line.split_once(',')
        .is_some_and(|(head, _)| head.trim().eq_ignore_ascii_case("SUB-RULE"))
}

pub(super) fn reference(line: &str) -> Result<Reference<'_>, &'static str> {
    let parts = fields(line)?;
    match parts.as_slice() {
        [_, name] if !name.contains(',') => Ok(Reference {
            name,
            condition: None,
            fallback: None,
        }),
        // Three fields are the mihomo form. The optional fourth field is
        // Meow's explicit target on exhaustion, never on a false condition.
        [_, condition, name] | [_, condition, name, _] => {
            unwrap_group(condition)?;
            Ok(Reference {
                name,
                condition: Some(condition),
                fallback: parts.get(3).copied(),
            })
        }
        _ => Err("invalid SUB-RULE reference"),
    }
}

fn has_terminal(guard: &Predicate) -> bool {
    match guard {
        Predicate::Match => true,
        Predicate::Not(inner) => has_terminal(inner),
        Predicate::And(list) | Predicate::Or(list) => list.iter().any(has_terminal),
        _ => false,
    }
}

impl Reference<'_> {
    pub(super) fn compile(
        &self,
        blocks: &SubRules,
        sets: &Sets,
        sites: &mut SiteIndex<'_>,
    ) -> Result<Box<Call>, &'static str> {
        let block = blocks.get(self.name).ok_or("unknown SUB-RULE block")?;
        let condition = if let Some(group) = self.condition {
            let (guard, _, _) = parse(unwrap_group(group)?, false, false, sets, sites)?;
            if has_terminal(&guard) {
                return Err("MATCH cannot guard a SUB-RULE");
            }
            guard
        } else {
            Predicate::Match
        };
        Ok(Box::new(Call {
            name: self.name.into(),
            condition,
            block: block.clone(),
        }))
    }
}

// Bound the recursion before descending, and also check completed heights.
// Otherwise a deep chain visited leaf-first could bypass a stack-only bound.
fn visit<'a>(
    name: &'a str,
    raw: &'a HashMap<String, Vec<String>>,
    heights: &mut HashMap<&'a str, u8>,
    order: &mut Vec<&'a str>,
    remaining: u8,
) -> Result<u8, String> {
    if let Some(&height) = heights.get(name) {
        return match height {
            0 => Err("cyclic SUB-RULE reference".into()),
            h if h > remaining => Err("SUB-RULE nesting limit exceeded".into()),
            _ => Ok(height),
        };
    }
    if remaining == 0 {
        return Err("SUB-RULE nesting limit exceeded".into());
    }
    let lines = raw.get(name).ok_or("unknown SUB-RULE block")?;
    heights.insert(name, 0);
    let mut height = 1;
    for (index, line) in lines.iter().enumerate() {
        if is_call(line) {
            let child = reference(line).map_err(|err| format!("sub-rule {}: {err}", index + 1))?;
            let child_height = visit(child.name, raw, heights, order, remaining - 1)?;
            height = height.max(1 + child_height);
        }
    }
    heights.insert(name, height);
    order.push(name);
    Ok(height)
}

impl Rules {
    #[cfg(test)]
    pub(crate) fn with_sub_rules(
        lines: &[String],
        raw: &HashMap<String, Vec<String>>,
        sets: &Sets,
        sites: &mut SiteIndex<'_>,
    ) -> Result<(Self, SubRules), String> {
        Self::controlled(lines, raw, sets, sites, super::RuleState::new(lines.len()))
    }

    pub(crate) fn controlled(
        lines: &[String],
        raw: &HashMap<String, Vec<String>>,
        sets: &Sets,
        sites: &mut SiteIndex<'_>,
        state: super::RuleState,
    ) -> Result<(Self, SubRules), String> {
        let mut order = Vec::with_capacity(raw.len());
        let mut heights = HashMap::with_capacity(raw.len());
        for name in raw.keys() {
            if name.trim().is_empty() {
                return Err("empty SUB-RULE block name".into());
            }
            visit(name, raw, &mut heights, &mut order, MAX_DEPTH)?;
        }
        drop(heights);
        let mut blocks = SubRules::with_capacity(order.len());
        for name in order {
            let mut block = Self::build(
                raw[name].iter().map(String::as_str),
                Some(sets),
                sites,
                &blocks,
                super::RuleState::default(),
            )?;
            block.block_id = u32::try_from(blocks.len()).map_err(|_| "too many sub-rules")?;
            blocks.insert(name.to_owned(), Arc::new(block));
        }
        let main = Self::build(
            lines.iter().map(String::as_str),
            Some(sets),
            sites,
            &blocks,
            state,
        )?;
        Ok((main, blocks))
    }
}

// Only misses can be visited again: a match or a request for more metadata
// propagates all the way out. Within a pass the only mutable input is whether
// resolved destination addresses have become visible to no-resolve predicates.
// Visit each DAG node at most once per visibility state. No heap allocation
// for the common case of a small number of sub-rules.
#[derive(Default)]
pub(super) struct Visits {
    seen: [u64; 2],
    extra: Option<Box<HashSet<(u32, bool)>>>,
}

impl Visits {
    pub(super) fn first(&mut self, id: u32, visible: bool) -> bool {
        if id < 64 {
            let bits = &mut self.seen[usize::from(visible)];
            let mask = 1u64 << id;
            let first = *bits & mask == 0;
            *bits |= mask;
            first
        } else {
            self.extra
                .get_or_insert_with(Default::default)
                .insert((id, visible))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Decision::*, Query};
    use std::cell::Cell;
    use std::path::Path;

    fn compile(main: &[&str], blocks: &[(&str, &[&str])]) -> Result<(Rules, SubRules), String> {
        let owned = |rules: &[&str]| {
            rules
                .iter()
                .map(|line| line.to_string())
                .collect::<Vec<_>>()
        };
        let raw = blocks
            .iter()
            .map(|(name, lines)| (name.to_string(), owned(lines)))
            .collect();
        Rules::with_sub_rules(
            &owned(main),
            &raw,
            &Sets::new(),
            &mut SiteIndex::new(Path::new(".")),
        )
    }

    #[test]
    fn call_respects_order_and_returns_to_the_immediate_caller() {
        let (rules, blocks) = compile(
            &[
                "DOMAIN,first.test,first",
                "SUB-RULE,(AND,((NETWORK,TCP),(DST-PORT,443))),outer",
                "DOMAIN-SUFFIX,test,main",
            ],
            &[
                ("outer", &["SUB-RULE,inner", "DOMAIN,second.test,second"]),
                ("inner", &["MATCH,PASS-RULE", "DOMAIN,third.test,third"]),
            ],
        )
        .unwrap();
        let q = |host| Query {
            host,
            port: 443,
            ..Default::default()
        };
        for (host, action) in [
            ("first.test", "first"),
            ("second.test", "second"),
            ("third.test", "third"),
            ("other.test", "main"),
        ] {
            assert_eq!(rules.decide(&q(host), |_, _| unreachable!()), Route(action));
        }
        assert_eq!(
            rules.decide(
                &Query {
                    udp: true,
                    ..q("third.test")
                },
                |_, _| false
            ),
            Route("main")
        );
        assert_eq!(
            rules.decide_traced(&q("third.test"), |_, _| false),
            (
                Route("third"),
                Some(("SubRules", "(AND,((NETWORK,TCP),(DST-PORT,443)))"))
            )
        );
        assert_eq!(rules.targets().collect::<Vec<_>>(), ["first", "main"]);
        let rows = serde_json::to_value(rules.display()).unwrap();
        assert_eq!(rows[1]["type"], "SubRules");
        assert_eq!(rows[1]["proxy"], "outer");
        assert_eq!(rows[2]["payload"], "test");
        let inner = serde_json::to_value(blocks["inner"].display()).unwrap();
        assert_eq!(inner[0]["proxy"], "PASS-RULE");
        assert_eq!(inner[1]["proxy"], "third");
    }

    #[test]
    fn false_conditions_and_earlier_hits_skip_all_enrichment() {
        let (rules, _) = compile(
            &["SUB-RULE,(NETWORK,UDP),outer", "MATCH,main"],
            &[
                (
                    "outer",
                    &[
                        "DOMAIN,fast.test,fast",
                        "SUB-RULE,(PROCESS-NAME,client),child",
                    ],
                ),
                ("child", &["IP-CIDR,192.0.2.0/24,ip"]),
            ],
        )
        .unwrap();
        let mut q = Query {
            host: "fast.test",
            ..Default::default()
        };
        assert_eq!(rules.decide(&q, |_, _| false), Route("main"));
        q.udp = true;
        assert_eq!(rules.decide(&q, |_, _| false), Route("fast"));
        q.host = "other.test";
        assert_eq!(rules.decide(&q, |_, _| false), Process);
        q.process = Some("unrelated");
        assert_eq!(rules.decide(&q, |_, _| false), Route("main"));
        q.process = Some("client");
        assert_eq!(rules.decide(&q, |_, _| false), Resolve);
        q.resolved = true;
        assert_eq!(rules.decide(&q, |_, _| false), Route("main"));
        let ips = ["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        q.ips = &ips;
        assert_eq!(rules.decide(&q, |_, _| false), Route("ip"));
    }

    #[test]
    fn shared_misses_are_rechecked_only_when_dns_visibility_changes() {
        let (rules, _) = compile(
            &[
                "SUB-RULE,known",
                "SUB-RULE,(NETWORK,TCP),resolve",
                "SUB-RULE,known",
                "MATCH,other",
            ],
            &[
                ("known", &["IP-CIDR,192.0.2.0/24,available,no-resolve"]),
                ("resolve", &["IP-CIDR,198.51.100.0/24,not-this"]),
            ],
        )
        .unwrap();
        let ips = ["192.0.2.4".parse().unwrap()];
        let mut q = Query {
            host: "dns.test",
            ..Default::default()
        };
        assert_eq!(rules.decide(&q, |_, _| false), Resolve);
        q.resolved = true;
        q.ips = &ips;
        let rows = serde_json::to_value(rules.display()).unwrap();
        assert_eq!(rows[2]["proxy"], "known");
        assert_eq!(rules.decide(&q, |_, _| false), Route("available"));
        q.udp = true;
        assert_eq!(rules.decide(&q, |_, _| false), Route("other"));
    }

    #[test]
    fn fallback_only_applies_after_a_true_exhausted_call() {
        let (rules, _) = compile(
            &[
                "SUB-RULE,empty",
                "SUB-RULE,(NETWORK,UDP),empty,fallback",
                "MATCH,main",
            ],
            &[("empty", &[])],
        )
        .unwrap();
        assert_eq!(rules.decide(&Query::default(), |_, _| false), Route("main"));
        assert_eq!(
            rules.decide(
                &Query {
                    udp: true,
                    ..Default::default()
                },
                |_, _| false
            ),
            Route("fallback")
        );
        assert_eq!(rules.targets().collect::<Vec<_>>(), ["fallback", "main"]);
    }

    #[test]
    fn cyclic_undefined_and_invalid_references_are_rejected_even_in_unreachable_blocks() {
        assert!(compile(&[], &[("a", &["SUB-RULE,a"])]).is_err());
        assert!(
            compile(
                &[],
                &[("a", &["SUB-RULE,(NETWORK,TCP),b"]), ("b", &["SUB-RULE,a"])]
            )
            .is_err()
        );
        assert!(compile(&[], &[("unused", &["SUB-RULE,missing"])]).is_err());
        for line in [
            "SUB-RULE,missing",
            "SUB-RULE,a,extra",
            "SUB-RULE,(MATCH),a",
            "SUB-RULE,(NOT,((MATCH))),a",
            "SUB-RULE,(SUB-RULE,a),a",
            "SUB-RULE,(NETWORK,UDP),a,",
            "SUB-RULE,(NETWORK,UDP),a,DIRECT,extra",
            "SUB-RULE,(DOMAIN,example.test)",
        ] {
            assert!(compile(&[line], &[("a", &[])]).is_err(), "{line}");
        }
    }

    #[test]
    fn repeated_calls_share_work_and_deep_chains_are_rejected() {
        let mut raw = HashMap::from([("0".to_owned(), vec!["GEOIP,ZZ,unused".into()])]);
        for i in 1..MAX_DEPTH {
            raw.insert(i.to_string(), vec![format!("SUB-RULE,{}", i - 1); 2]);
        }
        let build = |raw: &HashMap<String, Vec<String>>| {
            Rules::with_sub_rules(
                &[format!("SUB-RULE,{}", MAX_DEPTH - 1), "MATCH,end".into()],
                raw,
                &Sets::new(),
                &mut SiteIndex::new(Path::new(".")),
            )
        };
        let (rules, _) = build(&raw).unwrap();
        let count = Cell::new(0);
        let ips = ["192.0.2.1".parse().unwrap()];
        let q = Query {
            ips: &ips,
            ..Default::default()
        };
        assert_eq!(
            rules.decide(&q, |_, _| {
                count.set(count.get() + 1);
                false
            }),
            Route("end")
        );
        assert_eq!(count.get(), 1);
        raw.insert(
            MAX_DEPTH.to_string(),
            vec![format!("SUB-RULE,{}", MAX_DEPTH - 1)],
        );
        assert!(build(&raw).is_err());
        let mut visits = Visits::default();
        for id in [0, 63, 64, 9000] {
            assert!(visits.first(id, false));
            assert!(!visits.first(id, false));
            assert!(visits.first(id, true));
        }
    }
}
