//! IPv6 route ownership and validation, shared by all desktop devices.
use super::Config;
use anyhow::{Result, ensure};
use ipnet::Ipv6Net;
use route_manager::{Route, RouteManager};
use std::net::IpAddr;

pub(super) fn address(config: &Config) -> Result<Option<Ipv6Net>> {
    let Some(nets) = &config.inet6_address else {
        return Ok(None);
    };
    let [net] = nets.as_slice() else {
        anyhow::bail!("expected one IPv6 TUN address")
    };
    let ip = net.addr();
    ensure!(
        net.prefix_len() >= 64
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && !ip.is_unicast_link_local()
            && ip.to_ipv4_mapped().is_none(),
        "invalid IPv6 TUN address"
    );
    Ok(Some(*net))
}

pub(super) fn accept(local: Option<Ipv6Net>, dst: IpAddr, dns: bool) -> bool {
    match dst {
        IpAddr::V4(_) => true,
        IpAddr::V6(ip) => local.is_some_and(|net| dns || !net.contains(&ip)),
    }
}

pub(super) fn plan(config: &Config) -> Result<Vec<Ipv6Net>> {
    let includes = &config.route_address;
    let exclusions = &config.route_exclude_address;
    let Some(local) = address(config)? else {
        ensure!(
            !includes.iter().chain(exclusions).any(|n| n.contains(':')),
            "IPv6 routes require an IPv6 TUN address"
        );
        return Ok(Vec::new());
    };
    let mut holes = vec![
        "::/96".parse()?,
        "::ffff:0:0/96".parse()?,
        "fe80::/10".parse()?,
        "ff00::/8".parse()?,
    ];
    for item in exclusions.iter().filter(|n| n.contains(':')) {
        holes.push(item.parse::<Ipv6Net>()?.trunc());
    }
    let holes = Ipv6Net::aggregate(&holes);
    let mut queue = if includes.is_empty() {
        vec!["2000::/3".parse()?, "fc00::/7".parse()?]
    } else {
        let requested = includes
            .iter()
            .filter(|n| n.contains(':'))
            .map(|s| s.parse::<Ipv6Net>().map(|n| n.trunc()))
            .collect::<Result<Vec<_>, _>>()?;
        Ipv6Net::aggregate(&requested)
    };
    let mut result = Vec::new();
    while let Some(net) = queue.pop() {
        // The interface's kernel-connected prefix takes precedence. Avoid
        // generating over a hundred fragments to exclude its local peer.
        if local.contains(&net) || holes.iter().any(|h| h.contains(&net)) {
            continue;
        }
        if holes.iter().any(|h| net.contains(h)) {
            queue.extend(net.subnets(net.prefix_len() + 1)?);
        } else {
            ensure!(result.len() < 1024, "excessive number of IPv6 routes");
            result.push(net);
        }
    }
    Ok(result)
}

fn table() -> Result<Vec<(Ipv6Net, u32)>> {
    let mut out = Vec::new();
    for route in RouteManager::new()?.list()? {
        #[cfg(target_os = "linux")]
        if route.table() != 254 {
            continue;
        }
        #[cfg(target_os = "macos")]
        if route.if_scope() {
            continue;
        }
        if let IpAddr::V6(ip) = route.destination() {
            if route.prefix() != 0 {
                out.push((
                    Ipv6Net::new(ip, route.prefix())?.trunc(),
                    route.if_index().unwrap_or_default(),
                ));
            }
        }
    }
    Ok(out)
}

pub(super) struct Owned {
    added: Vec<Ipv6Net>,
    index: u32,
}

impl Owned {
    pub(super) fn install(index: u32, config: &Config) -> Result<Self> {
        let mut guard = Self {
            index,
            added: Vec::new(),
        };
        let planned = plan(config)?;
        if planned.is_empty() {
            return Ok(guard);
        }
        let existing = table()?;
        let mut manager = RouteManager::new()?;
        for net in planned {
            if existing.iter().any(|(n, _)| n.contains(&net)) {
                continue;
            }
            manager
                .add(&Route::new(net.network().into(), net.prefix_len()).with_if_index(index))?;
            guard.added.push(net);
        }
        ensure!(
            !guard.added.is_empty(),
            "IPv6 capture conflicts with existing routes"
        );
        guard.verify()?;
        Ok(guard)
    }
    pub(super) fn verify(&self) -> Result<()> {
        if self.added.is_empty() {
            return Ok(());
        }
        let current = table()?;
        ensure!(
            self.added
                .iter()
                .all(|n| current.contains(&(*n, self.index))),
            "IPv6 TUN route ownership changed"
        );
        Ok(())
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if self.added.is_empty() {
            return;
        }
        let Ok(mut manager) = RouteManager::new() else {
            return;
        };
        for net in self.added.iter().rev() {
            if table().is_ok_and(|entries| entries.contains(&(*net, self.index))) {
                let route =
                    Route::new(net.network().into(), net.prefix_len()).with_if_index(self.index);
                if let Err(error) = manager.delete(&route) {
                    eprintln!("IPv6 route cleanup failed: {error}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_route_excludes_both_families_and_guards_the_peer() {
        let mut config = Config::default();
        config.file_addresses(true);
        config.route_address = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
        config.route_exclude_address = vec!["192.0.2.1/32".into(), "2001:db8:40::/48".into()];
        let routes = plan(&config).unwrap();
        let hit = |s: &str| {
            routes
                .iter()
                .any(|n| n.contains(&s.parse::<std::net::Ipv6Addr>().unwrap()))
        };
        assert!(!hit("2001:db8:40::10") && hit("2001:db8:41::10") && !hit("2606:4700::1"));
        let v4 =
            super::super::routes::plan(&config.route_address, &config.route_exclude_address, None)
                .unwrap();
        assert_eq!(v4.len(), 8);
        let local = address(&config).unwrap();
        let peer = "fdfe:dcba:9876::2".parse().unwrap();
        assert!(!accept(local, peer, false) && accept(local, peer, true));
        config.file_addresses(false);
        assert!(plan(&config).is_err());
    }
}
