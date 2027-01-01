//! Compile listening sockets together with their authentication and routing
//! policies. Existing accept loops look up policy by bound address on reload.
mod ss;
pub(crate) mod tls;
pub(crate) mod tuic;
mod vmess;

pub(crate) fn private_user(name: &str) -> bool {
    name.len() == 36 && vmess::parse_uuid(name).is_ok()
}
use crate::{engine::Profile, proxies::Map};
use anyhow::{Context, Result, bail, ensure};
use meow_common::InboundRouteOverride;
use serde::Deserialize;
use smol_str::SmolStr;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    #[serde(alias = "socks5")]
    Socks,
    Mixed,
    // Only construct this listener together with a complete SS adapter.
    #[serde(skip)]
    Shadowsocks,
    #[serde(skip)]
    Vmess,
    #[serde(skip)]
    Tuic,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Ports {
    Single(u16),
    Range(String),
}

impl Ports {
    fn expand(&self) -> Result<Vec<u16>> {
        let mut out = Vec::new();
        let list = match self {
            Self::Single(p) => {
                ensure!(*p != 0, "zero listener port");
                return Ok(vec![*p]);
            }
            Self::Range(v) => v,
        };
        for part in list.split([',', '/']) {
            let part = part.trim();
            let (lo, hi) = part.split_once('-').unwrap_or((part, part));
            let lo: u16 = lo.trim().parse().context("invalid listener port")?;
            let hi: u16 = hi.trim().parse().context("invalid listener port")?;
            ensure!(lo > 0 && lo <= hi, "invalid listener range");
            ensure!(
                out.len() + usize::from(hi - lo) < 65535,
                "too many listener ports"
            );
            out.extend(lo..=hi);
        }
        Ok(out)
    }
}

// Never silently open a plaintext listener for a TLS or mTLS declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Spec {
    name: String,
    #[serde(rename = "type")]
    protocol: Protocol,
    listen: Option<String>,
    port: Ports,
    udp: Option<bool>,
    users: Option<Vec<User>>,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    client_auth_type: String,
    #[serde(default)]
    client_auth_cert: String,
    proxy: Option<String>,
    rule: Option<String>,
    #[serde(default)]
    routing_mark: u32,
}

pub(crate) struct Vmess {
    pub user: SmolStr,
    uuid: [u8; 16],
    pub server: Arc<meow_proxy::vmess::server::Server>,
}

impl PartialEq for Vmess {
    fn eq(&self, other: &Self) -> bool {
        self.user == other.user && Arc::ptr_eq(&self.server, &other.server)
    }
}
impl Eq for Vmess {}

#[derive(PartialEq, Eq)]
pub struct Listener {
    pub name: SmolStr,
    pub(crate) tls: Option<Arc<tls::Tls>>,
    pub(crate) ss: Option<Arc<crate::ss_server::Server>>,
    pub(crate) vmess: Option<Arc<Vmess>>,
    pub protocol: Protocol,
    pub udp: bool,
    pub auth: Arc<[String]>,
    access: Arc<Access>,
    inherited: bool,
    pub route: Option<Arc<InboundRouteOverride>>,
}

#[derive(PartialEq, Eq)]
struct Access {
    allow: Option<Vec<ipnet::IpNet>>,
    deny: Vec<ipnet::IpNet>,
    skip: Vec<ipnet::IpNet>,
}

impl Listener {
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        !self.access.deny.iter().any(|n| n.contains(&ip))
            && self
                .access
                .allow
                .as_ref()
                .is_none_or(|nets| nets.iter().any(|n| n.contains(&ip)))
    }
    // Skip rules apply to inherited credentials only. A listener with
    // explicit local accounts must keep its own authentication policy.
    pub fn requires_auth(&self, ip: IpAddr) -> bool {
        !self.auth.is_empty()
            && !(self.inherited
                && self
                    .access
                    .skip
                    .iter()
                    .any(|n| n.contains(&ip.to_canonical())))
    }
}

#[derive(Clone)]
pub struct Ingress {
    pub address: SocketAddr,
    pub local_ip: IpAddr,
    pub accepted: Arc<Listener>,
    pub user: Option<SmolStr>,
}

pub type Bindings = HashMap<SocketAddr, Arc<Listener>>;

pub(crate) fn tuic_listener(p: &Profile) -> Arc<Listener> {
    Arc::new(Listener {
        name: SmolStr::new_static("DEFAULT-TUIC"),
        tls: None,
        protocol: Protocol::Tuic,
        ss: None,
        vmess: None,
        udp: true,
        auth: Arc::from([]),
        access: Arc::new(Access {
            allow: if p.allow_lan {
                p.lan_allowed_ips.clone()
            } else {
                None
            },
            deny: if p.allow_lan {
                p.lan_disallowed_ips.clone().unwrap_or_default()
            } else {
                Vec::new()
            },
            skip: Vec::new(),
        }),
        inherited: false,
        route: None,
    })
}

fn address(raw: Option<&str>, lan: bool) -> Result<IpAddr> {
    match raw {
        None | Some("*" | "" | "0.0.0.0") => Ok(if lan {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        }
        .into()),
        Some("::") if !lan => Ok(std::net::Ipv6Addr::LOCALHOST.into()),
        Some(v) => {
            let ip: IpAddr = v.parse().context("invalid listener address")?;
            ensure!(
                lan || ip.to_canonical().is_loopback(),
                "non-loopback listener requires LAN access"
            );
            Ok(ip)
        }
    }
}

#[cfg(test)]
pub fn compile(p: &mut Profile, proxies: &Map) -> Result<Bindings> {
    compile_for(p, proxies, None)
}

#[cfg(test)]
pub fn compile_for(
    p: &mut Profile,
    proxies: &Map,
    previous: Option<&Bindings>,
) -> Result<Bindings> {
    compile_at(p, proxies, previous, std::path::Path::new("."))
}

pub fn compile_at(
    p: &mut Profile,
    proxies: &Map,
    previous: Option<&Bindings>,
    root: &std::path::Path,
) -> Result<Bindings> {
    let mut bindings = Bindings::new();
    let mut names = HashSet::new();
    if p.tuic_server.enable {
        names.insert("DEFAULT-TUIC".to_owned());
    }
    // Keep the same backing storage available for the controller's user-only
    // view until staging is complete. Never clone the passwords.
    let global = &p.authentication;
    let access = Arc::new(Access {
        allow: if p.allow_lan {
            p.lan_allowed_ips.clone()
        } else {
            None
        },
        deny: if p.allow_lan {
            p.lan_disallowed_ips.clone().unwrap_or_default()
        } else {
            vec![]
        },
        skip: p.skip_auth_prefixes.clone().unwrap_or_default(),
    });
    let default = if p.allow_lan {
        address(p.bind_address.as_deref(), true)?
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    let mut add = |addr: SocketAddr, spec: Arc<Listener>| -> Result<()> {
        ensure!(
            bindings.insert(addr, spec).is_none(),
            "duplicate listener address"
        );
        Ok(())
    };
    for (port, name, protocol) in [
        (p.mixed_port, "DEFAULT-MIXED", Protocol::Mixed),
        (p.socks_port, "DEFAULT-SOCKS", Protocol::Socks),
        (p.port, "DEFAULT-HTTP", Protocol::Http),
    ] {
        if port > 0 {
            names.insert(name.to_owned());
            add(
                SocketAddr::new(default, port),
                Arc::new(Listener {
                    name: SmolStr::new_static(name),
                    tls: None,
                    ss: None,
                    vmess: None,
                    protocol,
                    udp: protocol != Protocol::Http,
                    auth: global.clone(),
                    access: access.clone(),
                    inherited: true,
                    route: None,
                }),
            )?;
        }
    }
    p.ss_public = None;
    if let Some(settings) = ss::parse(p.ss_config.as_deref().unwrap_or_default(), p.allow_lan)? {
        let addr = settings.addr;
        // The replay filter belongs to the credentials, not a port. Retain
        // it across a move of the single top-level ss-config listener.
        let reusable = previous
            .and_then(|prior| prior.values().find_map(|entry| entry.ss.as_ref()))
            .filter(|server| server.matches(&settings.method, &settings.password));
        let server = match reusable {
            Some(server) => server.clone(),
            None => Arc::new(crate::ss_server::Server::new(
                addr,
                &settings.method,
                &settings.password,
            )?),
        };
        const NAME: &str = "DEFAULT-SS";
        names.insert(NAME.to_owned());
        add(
            addr,
            Arc::new(Listener {
                name: SmolStr::new_static(NAME),
                tls: None,
                ss: Some(server),
                vmess: None,
                protocol: Protocol::Shadowsocks,
                udp: true,
                auth: Arc::from([]),
                access: access.clone(),
                inherited: false,
                route: None,
            }),
        )?;
        p.ss_public = Some(settings.redacted());
    }
    p.vmess_public = None;
    if let Some(settings) =
        vmess::parse(p.vmess_config.as_deref().unwrap_or_default(), p.allow_lan)?
    {
        use subtle::ConstantTimeEq;
        // Moving the listener or renaming an account must keep its replay
        // window. Admission checks still compare the current username and ACL.
        let server = previous
            .and_then(|prior| prior.values().find_map(|entry| entry.vmess.as_ref()))
            .filter(|entry| bool::from(entry.uuid.ct_eq(&settings.uuid)))
            .map(|entry| entry.server.clone())
            .unwrap_or_else(|| Arc::new(meow_proxy::vmess::server::Server::new(settings.uuid)));
        const NAME: &str = "DEFAULT-VMESS";
        names.insert(NAME.to_owned());
        p.vmess_public = Some(settings.redacted());
        add(
            settings.addr,
            Arc::new(Listener {
                name: SmolStr::new_static(NAME),
                tls: None,
                ss: None,
                vmess: Some(Arc::new(Vmess {
                    user: settings.username.into(),
                    uuid: settings.uuid,
                    server,
                })),
                protocol: Protocol::Vmess,
                udp: true,
                auth: Arc::from([]),
                access: access.clone(),
                inherited: false,
                route: None,
            }),
        )?;
    }
    for spec in std::mem::take(&mut p.listeners) {
        ensure!(
            !spec.name.is_empty() && names.insert(spec.name.clone()),
            "empty or duplicate listener name"
        );
        ensure!(
            spec.routing_mark == 0,
            "routing-mark is not supported on macOS"
        );
        let ip = address(spec.listen.as_deref(), p.allow_lan)?;
        let override_route = InboundRouteOverride::new(spec.proxy.as_deref(), spec.rule.as_deref());
        if let Some(tag) = override_route.as_ref().and_then(|r| r.proxy.as_deref()) {
            ensure!(proxies.contains_key(tag), "unknown listener proxy");
        }
        let inherited = spec.users.is_none();
        let auth = match spec.users {
            None => global.clone(),
            Some(users) => {
                let mut seen = HashSet::new();
                let mut auth = Vec::new();
                for user in users {
                    if user.username.is_empty()
                        || user.username.contains(':')
                        || user.password.is_empty()
                        || !seen.insert(user.username.clone())
                    {
                        bail!("invalid or duplicate listener user")
                    }
                    auth.push(format!("{}:{}", user.username, user.password));
                }
                Arc::from(auth)
            }
        };
        let mut tls = tls::load(
            root,
            &spec.certificate,
            &spec.private_key,
            &spec.client_auth_type,
            &spec.client_auth_cert,
        )?;
        // Keep sessions across unrelated rule changes only for the same
        // named endpoint and the same authenticated material. File contents
        // are checked again on reload even when the path is unchanged.
        let ports = spec.port.expand()?;
        if tls.is_some()
            && let Some(old) = previous.and_then(|map| map.get(&SocketAddr::new(ip, ports[0])))
            && old.name.as_str() == spec.name
            && old.protocol == spec.protocol
            && old.tls == tls
        {
            tls = old.tls.clone();
        }
        let policy = Arc::new(Listener {
            name: spec.name.into(),
            tls,
            ss: None,
            vmess: None,
            protocol: spec.protocol,
            udp: spec.udp.unwrap_or(true) && spec.protocol != Protocol::Http,
            auth,
            access: access.clone(),
            inherited,
            route: override_route.map(Arc::new),
        });
        for port in ports {
            add(SocketAddr::new(ip, port), policy.clone())?;
        }
    }
    Ok(bindings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vmess_migration_keeps_replay_window_when_only_user_and_port_change() {
        let mut p = Profile {
            vmess_config: Some("vmess://one:10000000-0000-4000-8000-000000000001@:8211".into()),
            ..Default::default()
        };
        let first = compile(&mut p, &Map::new()).unwrap();
        let old = first.values().next().unwrap().vmess.as_ref().unwrap();
        for (suffix, same) in [(1, true), (2, false)] {
            p.vmess_config = Some(format!(
                "vmess://two:10000000-0000-4000-8000-00000000000{suffix}@:8212"
            ));
            let second = compile_for(&mut p, &Map::new(), Some(&first)).unwrap();
            let moved = second.values().next().unwrap().vmess.as_ref().unwrap();
            assert_eq!(Arc::ptr_eq(&old.server, &moved.server), same);
            assert!(old != moved);
            assert!(!p.vmess_public.as_deref().unwrap().contains("10000000-"));
        }
    }
    #[test]
    fn ss_port_migration_keeps_replay_state_only_for_the_same_credential() {
        let mut p = Profile {
            ss_config: Some("ss://aes-128-gcm:test@:8201".into()),
            ..Default::default()
        };
        let first = compile(&mut p, &Map::new()).unwrap();
        let server = first.values().next().unwrap().ss.as_ref().unwrap();
        for (password, same) in [("test", true), ("changed", false)] {
            p.ss_config = Some(format!("ss://aes-128-gcm:{password}@:8202"));
            let second = compile_for(&mut p, &Map::new(), Some(&first)).unwrap();
            let moved = second.values().next().unwrap().ss.as_ref().unwrap();
            assert_eq!(Arc::ptr_eq(server, moved), same);
        }
    }
    #[test]
    fn acl_precedes_skip_and_canonicalizes_mapped_ip() {
        let mut profile = Profile {
            allow_lan: true,
            mixed_port: 5151,
            authentication: vec!["alice:abc".into()].into(),
            lan_allowed_ips: Some(vec!["10.0.0.0/8".parse().unwrap()]),
            lan_disallowed_ips: Some(vec!["10.1.0.0/16".parse().unwrap()]),
            skip_auth_prefixes: Some(vec!["10.0.0.0/15".parse().unwrap()]),
            ..Default::default()
        };
        let bindings = compile(&mut profile, &Map::new()).unwrap();
        let l = bindings.values().next().unwrap();
        assert!(!l.permits("::ffff:10.1.0.1".parse().unwrap()));
        assert!(!l.permits("192.0.2.1".parse().unwrap()));
        assert!(l.permits("10.0.0.1".parse().unwrap()));
        assert!(!l.requires_auth("::ffff:10.0.0.1".parse().unwrap()));
        assert!(l.requires_auth("10.2.0.1".parse().unwrap()));
    }

    #[test]
    fn port_ranges_and_local_only_bindings() {
        assert_eq!(
            Ports::Range("8000-8002,8100/8200".into()).expand().unwrap(),
            [8000, 8001, 8002, 8100, 8200]
        );
        for value in ["-1", "0", "9000-50", "65536", "8,"] {
            assert!(Ports::Range(value.into()).expand().is_err());
        }
        assert!(address(Some("0.0.0.0"), false).unwrap().is_loopback());
        assert!(address(Some("192.0.2.50"), false).is_err());
        assert!(address(Some("::"), false).unwrap().is_loopback());
    }
}
