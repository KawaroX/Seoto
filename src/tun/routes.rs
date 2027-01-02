//! IPv4 split routing. Use Darwin's routing messages instead of parsing netstat
//! (an abbreviated network and a scoped default can look like a real default).
use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;

const CONTROL: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 30);

fn overlaps(net: &Ipv4Net, protected: &Ipv4Net) -> bool {
    net.contains(protected) || protected.contains(net)
}

/// Never install a route with destination key 0.0.0.0. XNU's IP_BOUND_IF
/// fallback looks up this key to find the physical default. Even 0/1 would
/// shadow it. Also leave loopback, link-local and multicast outside utun.
pub(super) fn plan(
    inclusions: &[String],
    exclusions: &[String],
    pool: Option<Ipv4Net>,
) -> Result<Vec<Ipv4Net>> {
    let reserved = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"];
    let mut holes = Vec::new();
    for cidr in reserved.into_iter().chain(
        exclusions
            .iter()
            .filter(|s| !s.contains(':'))
            .map(String::as_str),
    ) {
        let hole = cidr
            .parse::<Ipv4Net>()
            .context("invalid IPv4 tun.route-exclude-address")?
            .trunc();
        ensure!(
            !overlaps(&hole, &CONTROL),
            "tun.route-exclude-address overlaps TUN control addresses"
        );
        holes.push(hole);
    }
    // Aggregated, disjoint exclusions have monotonic upper endpoints. Walk
    // only the branches that intersect a hole, keeping every other prefix.
    let mut holes = Ipv4Net::aggregate(&holes);
    holes.sort_unstable_by_key(Ipv4Net::network);
    // The default is used only when no inclusion was configured. Deduplicate
    // and merge adjoining prefixes before subtracting reserved addresses.
    let mut pending = if inclusions.is_empty() {
        vec![Ipv4Net::default()]
    } else {
        let requested = inclusions
            .iter()
            .filter(|s| !s.contains(':'))
            .map(|s| {
                s.parse::<Ipv4Net>()
                    .map(|n| n.trunc())
                    .context("invalid IPv4 tun.route-address")
            })
            .collect::<Result<Vec<_>>>()?;
        Ipv4Net::aggregate(&requested)
    };
    let mut kept = Vec::new();
    while let Some(net) = pending.pop() {
        let next = holes.partition_point(|n| n.broadcast() < net.network());
        if let Some(hole) = holes.get(next) {
            if hole.contains(&net) {
                continue;
            }
            if net.contains(hole) {
                pending.extend(net.subnets(net.prefix_len() + 1)?);
                continue;
            }
        }
        ensure!(kept.len() < 1024, "excessive number of split routes");
        kept.push(net);
    }
    ensure!(
        !kept.is_empty(),
        "tun.route-address leaves no usable routes"
    );
    if let Some(range) = pool {
        // The pool reserves its own first four addresses. With a different
        // network base, our point-to-point addresses could be handed to hosts.
        ensure!(
            !overlaps(&range, &CONTROL) || range.network() == CONTROL.network(),
            "fake-ip-range allocates TUN control addresses"
        );
        // Inputs are aggregated before subtraction. Any fragmentation inside
        // the pool here means at least one address is not covered.
        ensure!(
            kept.iter().any(|net| net.contains(&range)),
            "tun.route-address must cover the entire fake-ip-range after exclusions"
        );
    }
    Ok(kept)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Uplink {
    pub name: String,
    index: u32,
    gateway: Option<IpAddr>,
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(super) struct Table {
    defaults: Vec<Uplink>,
    // Unscoped prefixes only, paired with the original kernel interface index.
    entries: Vec<(Ipv4Net, u32)>,
}

impl Table {
    fn uplink(&self) -> Result<&Uplink> {
        let [link] = self.defaults.as_slice() else {
            anyhow::bail!("expected one unscoped IPv4 default route")
        };
        #[cfg(target_os = "macos")]
        ensure!(
            link.index != 0
                && ["en", "bridge", "bond", "vlan"].iter().any(|&prefix| {
                    link.name
                        .strip_prefix(prefix)
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                }),
            "cannot identify a physical default interface, refusing auto-route"
        );
        #[cfg(not(target_os = "macos"))]
        ensure!(
            link.index != 0
                && !link.name.is_empty()
                && link.name != "lo"
                && !link.name.to_ascii_lowercase().contains("loopback"),
            "invalid default interface"
        );
        Ok(link)
    }

    fn check_conflicts(&self, index: u32, pool: Option<Ipv4Net>) -> Result<()> {
        for (net, iface) in &self.entries {
            if index != 0 && *iface == index {
                continue;
            }
            ensure!(
                net.prefix_len() != 1 && !net.network().is_unspecified(),
                "another split default route is active"
            );
            ensure!(
                !overlaps(net, &CONTROL) && !pool.is_some_and(|p| overlaps(net, &p)),
                "another interface routes the TUN / fake-IP range"
            );
        }
        Ok(())
    }
}

pub(super) trait System {
    fn table(&self) -> Result<Table>;
    fn change(&self, add: bool, net: Ipv4Net, index: u32) -> Result<()>;
}

#[cfg(target_os = "macos")]
pub(super) struct Darwin;

#[cfg(target_os = "macos")]
fn platform_table(routes: impl IntoIterator<Item = route_manager::Route>) -> Result<Table> {
    let mut result = Table::default();
    for route in routes {
        let IpAddr::V4(ip) = route.destination() else {
            continue;
        };
        if route.if_scope() {
            continue;
        }
        let net = Ipv4Net::new(ip, route.prefix())?.trunc();
        let index = route.if_index().unwrap_or_default();
        if route.prefix() == 0 && ip.is_unspecified() {
            ensure!(
                route.kind() == route_manager::RouteKind::Unicast,
                "invalid IPv4 default"
            );
            result.defaults.push(Uplink {
                name: route.if_name().cloned().unwrap_or_default(),
                index,
                gateway: route.gateway(),
            });
        } else if !(route.if_name().is_some_and(|name| name == "lo0")
            && net.prefix_len() == 32
            && ip == Ipv4Addr::new(198, 18, 0, 1)
            && route.kind() == route_manager::RouteKind::Unicast)
        {
            // Only our point-to-point interface's local host alias is
            // harmless. Never disregard loopback blackhole/reject networks.
            result.entries.push((net, index));
        }
    }
    Ok(result)
}

#[cfg(target_os = "macos")]
impl System for Darwin {
    fn table(&self) -> Result<Table> {
        platform_table(route_manager::RouteManager::new()?.list()?)
    }

    fn change(&self, add: bool, net: Ipv4Net, index: u32) -> Result<()> {
        let mut manager = route_manager::RouteManager::new()?;
        let route =
            route_manager::Route::new(net.network().into(), net.prefix_len()).with_if_index(index);
        if add {
            manager
                .add(&route)
                .with_context(|| format!("cannot add utun route {net}"))?;
        } else {
            // RTM_DELETE on Darwin can address an unscoped prefix alone.
            // Recheck ownership immediately before each removal.
            if self.table()?.entries.contains(&(net, index)) {
                manager
                    .delete(&route)
                    .with_context(|| format!("cannot remove utun route {net}"))?;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
use Darwin as Native;
#[cfg(not(target_os = "macos"))]
pub(super) struct Native;

#[cfg(not(target_os = "macos"))]
impl System for Native {
    fn table(&self) -> Result<Table> {
        let mut result = Table::default();
        let mut best = None;
        for route in route_manager::RouteManager::new()?.list()? {
            #[cfg(target_os = "linux")]
            if route.table() != 254 {
                continue;
            }
            let IpAddr::V4(ip) = route.destination() else {
                continue;
            };
            let index = route.if_index().unwrap_or_default();
            if route.prefix() != 0 {
                result
                    .entries
                    .push((Ipv4Net::new(ip, route.prefix())?.trunc(), index));
                continue;
            }
            let metric = route.metric().unwrap_or_default();
            #[cfg(windows)]
            let metric = metric.saturating_add(
                meow_common::outbound_iface::interface_metric_v4(index).unwrap_or(u32::MAX),
            );
            // Preserve the current route on ties by using the kernel's order.
            if best.is_some_and(|cost| cost <= metric) {
                continue;
            }
            best = Some(metric);
            result.defaults = vec![Uplink {
                name: route.if_name().cloned().unwrap_or_default(),
                index,
                gateway: route.gateway(),
            }];
        }
        Ok(result)
    }

    fn change(&self, add: bool, net: Ipv4Net, index: u32) -> Result<()> {
        let mut manager = route_manager::RouteManager::new()?;
        let route =
            route_manager::Route::new(net.network().into(), net.prefix_len()).with_if_index(index);
        // Netlink CREATE|EXCL and CreateIpForwardEntry2 never replace a
        // concurrent route. Removal includes the exact device index.
        if add {
            manager.add(&route)?;
        } else {
            manager.delete(&route)?;
        }
        Ok(())
    }
}

// Ebbline owns the split routes. Its service leaves the default route intact.
pub(super) fn leased_uplink() -> Result<Uplink> {
    Native.table()?.uplink().cloned()
}

pub(super) fn physical(predecessor: u32, pool: Option<Ipv4Net>) -> Result<Uplink> {
    let table = Native.table()?;
    // During staging only, a manual-route predecessor can still own the
    // peer host route. At activation the old registration has been dropped.
    table.check_conflicts(predecessor, pool)?;
    table.uplink().cloned()
}

pub(super) fn ensure_manual_device_available(control: Ipv4Net) -> Result<()> {
    let table = Native.table()?;
    ensure!(
        !table.entries.iter().any(|(net, _)| {
            // A manually selected /30 may sit under another tunnel's
            // broad split-default routes. Preserve the original conflict
            // policy for the default endpoint and all specific networks.
            (control == CONTROL || net.prefix_len() >= 8) && overlaps(net, &control)
        }),
        "another interface routes the TUN control addresses"
    );
    Ok(())
}

pub(super) struct Owned<S: System> {
    system: S,
    index: u32,
    added: Vec<Ipv4Net>,
    pool: Option<Ipv4Net>,
}

impl<S: System> Owned<S> {
    fn apply(
        system: S,
        index: u32,
        inclusions: &[String],
        exclusions: &[String],
        pool: Option<Ipv4Net>,
        physical: &str,
    ) -> Result<Self> {
        let table = system.table()?;
        ensure!(
            index != 0 && table.uplink()?.index != index && table.uplink()?.name == physical,
            "default interface changed during TUN setup"
        );
        table.check_conflicts(index, pool)?;
        let mut guard = Self {
            system,
            index,
            added: Vec::new(),
            pool,
        };
        for net in plan(inclusions, exclusions, pool)? {
            // Do not shadow a pre-existing route that is less specific than
            // one of our fragments. More specific routes already win.
            if table.entries.iter().any(|(old, _)| old.contains(&net)) {
                continue;
            }
            guard.system.change(true, net, index)?;
            guard.added.push(net);
        }
        ensure!(
            guard.verify()?.name == physical,
            "interface changed during TUN startup"
        );
        Ok(guard)
    }

    pub(super) fn verify(&self) -> Result<Uplink> {
        self.changed_uplink()?
            .context("no physical IPv4 default route")
    }

    pub(super) fn changed_uplink(&self) -> Result<Option<Uplink>> {
        let table = self.system.table()?;
        table.check_conflicts(self.index, self.pool)?;
        ensure!(
            !self.added.is_empty()
                && self
                    .added
                    .iter()
                    .all(|net| table.entries.contains(&(*net, self.index))),
            "could not verify ownership of all utun routes"
        );
        if table.defaults.is_empty() {
            return Ok(None);
        }
        Ok(Some(table.uplink()?.clone()))
    }
}

impl<S: System> Drop for Owned<S> {
    fn drop(&mut self) {
        if self.added.is_empty() {
            return;
        }
        let Ok(table) = self.system.table() else {
            eprintln!("Cannot verify route ownership, deferring cleanup to utun detachment");
            return;
        };
        for &net in self.added.iter().rev() {
            if table.entries.contains(&(net, self.index)) {
                if let Err(err) = self.system.change(false, net, self.index) {
                    eprintln!("TUN route cleanup: {err}");
                }
            }
        }
    }
}

pub(super) fn install(
    index: u32,
    inclusions: &[String],
    exclusions: &[String],
    pool: Option<Ipv4Net>,
    physical: &str,
) -> Result<Owned<Native>> {
    Owned::apply(Native, index, inclusions, exclusions, pool, physical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn split_excludes_both_boundaries_and_never_shadows_zero() {
        let nets = plan(&[], &["100.64.0.0/10".into(), "100.65.0.0/16".into()], None).unwrap();
        let routed = |s: &str| {
            nets.iter()
                .any(|net| net.contains(&s.parse::<Ipv4Addr>().unwrap()))
        };
        for ip in [
            "0.0.0.1",
            "100.64.0.0",
            "100.127.255.255",
            "127.1.2.3",
            "169.254.1.2",
            "224.1.1.1",
        ] {
            assert!(!routed(ip));
        }
        for ip in [
            "100.63.255.255",
            "100.128.0.0",
            "198.18.0.4",
            "1.1.1.1",
            "203.0.113.4",
        ] {
            assert!(routed(ip));
        }
        assert!(nets.iter().all(|net| !net.network().is_unspecified()));
        assert!(plan(&[], &["198.18.0.0/15".into()], None).is_err());
        assert!(
            plan(
                &[],
                &["198.18.23.0/24".into()],
                Some("198.18.0.0/16".parse().unwrap())
            )
            .is_err()
        );
    }

    #[test]
    fn automatic_routes_must_cover_the_configured_pool_after_exclusions() {
        let pool = Some("192.0.2.0/24".parse().unwrap());
        let half = "192.0.2.0/25".to_string();
        assert!(plan(std::slice::from_ref(&half), &[], pool).is_err());
        assert!(plan(&[half, "192.0.2.128/25".into()], &[], pool).is_ok());
        assert!(plan(&[], &["192.0.2.33/32".into()], pool).is_err());
        assert!(plan(&[], &["198.18.23.0/24".into()], pool).is_ok());
        assert!(plan(&[], &["198.18.23.0/24".into()], None).is_ok());
        assert!(plan(&[], &[], Some("198.16.0.0/14".parse().unwrap())).is_err());
        assert!(plan(&[], &[], Some("127.0.0.0/16".parse().unwrap())).is_err());
    }

    #[test]
    fn custom_pool_conflicts_are_checked_before_and_after_installation() {
        let pool = Some("192.0.2.0/24".parse().unwrap());
        let mock = Mock {
            routes: Rc::new(RefCell::new(sample())),
            fail_after: None,
        };
        let collision = ("192.0.2.99/32".parse().unwrap(), 2);
        mock.routes.borrow_mut().entries.push(collision);
        assert!(mock.table().unwrap().check_conflicts(9, None).is_ok());
        assert!(Owned::apply(mock.clone(), 9, &[], &[], pool, "en0").is_err());
        mock.routes.borrow_mut().entries.pop();
        assert_eq!(mock.table().unwrap(), sample());
        let owned = Owned::apply(mock.clone(), 9, &[], &[], pool, "en0").unwrap();
        mock.routes.borrow_mut().entries.push(collision);
        assert!(owned.verify().is_err());
        drop(owned);
        let mut expected = sample();
        expected.entries.push(collision);
        assert_eq!(mock.table().unwrap(), expected);
    }

    #[test]
    fn explicit_routes_are_never_broadened_by_aggregation_or_exclusions() {
        let include = [
            "192.0.2.9/25".into(),
            "192.0.2.128/25".into(),
            "192.0.2.128/26".into(),
            "127.0.0.0/8".into(),
        ];
        let nets = plan(&include, &["192.0.2.64/26".into()], None).unwrap();
        for last in 0..=255 {
            let ip = Ipv4Addr::new(192, 0, 2, last);
            assert_eq!(
                nets.iter().filter(|n| n.contains(&ip)).count(),
                usize::from(!(64..128).contains(&last))
            );
        }
        let allowed: Ipv4Net = "192.0.2.0/24".parse().unwrap();
        assert!(nets.iter().all(|n| allowed.contains(n)));
        assert!(plan(&["192.0.2.0/24".into()], &["192.0.0.0/16".into()], None).is_err());
        assert!(plan(&["::/0".into()], &[], None).is_err());
        assert_eq!(
            plan(&["0.0.0.0/0".into()], &[], None).unwrap(),
            plan(&[], &[], None).unwrap()
        );
    }

    fn sample() -> Table {
        Table {
            defaults: vec![Uplink {
                name: "en0".into(),
                index: 1,
                gateway: None,
            }],
            entries: vec![("100.64.0.0/10".parse().unwrap(), 4)],
        }
    }

    #[test]
    fn only_our_live_manual_peer_can_be_ignored_during_staging() {
        let mut table = sample();
        table.entries.push(("198.18.0.2/32".parse().unwrap(), 7));
        assert!(table.check_conflicts(7, None).is_ok());
        assert!(table.check_conflicts(0, None).is_err());
        assert!(table.check_conflicts(8, None).is_err());
        table.entries.push(("198.18.0.0/30".parse().unwrap(), 8));
        assert!(table.check_conflicts(7, None).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn two_defaults_differ_by_scope_and_a_split_default_is_not_an_uplink() {
        use route_manager::Route;
        let default = Route::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        let rows = [
            default
                .clone()
                .with_if_name("utun4".into())
                .with_if_index(4)
                .with_if_scope(true),
            default.with_if_name("en0".into()).with_if_index(1),
            Route::new(Ipv4Addr::new(128, 0, 0, 0).into(), 1).with_if_index(5),
        ];
        let table = platform_table(rows).unwrap();
        assert_eq!(table.uplink().unwrap().name, "en0");
        assert!(table.check_conflicts(9, None).is_err());
    }

    #[derive(Clone)]
    struct Mock {
        routes: Rc<RefCell<Table>>,
        fail_after: Option<usize>,
    }
    impl System for Mock {
        fn table(&self) -> Result<Table> {
            Ok(self.routes.borrow().clone())
        }
        fn change(&self, add: bool, net: Ipv4Net, index: u32) -> Result<()> {
            let mut table = self.routes.borrow_mut();
            if add {
                ensure!(
                    self.fail_after != Some(table.entries.len()),
                    "simulated failure"
                );
                table.entries.push((net, index));
            } else {
                let pos = table
                    .entries
                    .iter()
                    .position(|entry| *entry == (net, index))
                    .unwrap();
                table.entries.remove(pos);
            }
            Ok(())
        }
    }

    #[test]
    fn failed_setup_rollback_and_no_delete_after_reassignment() {
        let mut mock = Mock {
            routes: Rc::new(RefCell::new(sample())),
            fail_after: Some(4),
        };
        assert!(Owned::apply(mock.clone(), 9, &[], &[], None, "en0").is_err());
        assert_eq!(mock.table().unwrap(), sample());
        mock.fail_after = None;
        let owned =
            Owned::apply(mock.clone(), 9, &[], &["100.64.0.0/10".into()], None, "en0").unwrap();
        let first = owned.added[0];
        mock.routes.borrow_mut().entries[1].1 = 88;
        assert!(owned.verify().is_err());
        drop(owned);
        let mut expected = sample();
        expected.entries.push((first, 88));
        assert_eq!(mock.table().unwrap(), expected);
    }

    #[test]
    fn no_route_changes_on_conflict_or_during_a_link_transition() {
        let mock = Mock {
            routes: Rc::new(RefCell::new(sample())),
            fail_after: None,
        };
        mock.routes
            .borrow_mut()
            .entries
            .push(("128.0.0.0/1".parse().unwrap(), 6));
        let original = mock.table().unwrap();
        assert!(Owned::apply(mock.clone(), 9, &[], &[], None, "en0").is_err());
        assert_eq!(mock.table().unwrap(), original);
        mock.routes.borrow_mut().entries.pop();
        let owned =
            Owned::apply(mock.clone(), 9, &[], &["100.64.0.0/10".into()], None, "en0").unwrap();
        let active = mock.table().unwrap();
        let mut next = mock.routes.borrow_mut().defaults.pop().unwrap();
        assert_eq!(owned.changed_uplink().unwrap(), None);
        next.gateway = Some(Ipv4Addr::new(192, 0, 2, 1).into());
        mock.routes.borrow_mut().defaults.push(next.clone());
        assert_eq!(owned.verify().unwrap(), next);
        assert_ne!(owned.verify().unwrap(), active.defaults[0]);
        mock.routes.borrow_mut().defaults[0].name = "utun3".into();
        assert!(owned.changed_uplink().is_err());
        assert_eq!(mock.table().unwrap().entries, active.entries);
        drop(owned);
        assert_eq!(mock.table().unwrap().entries, sample().entries);
    }
}
