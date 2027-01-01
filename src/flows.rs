//! No per-flow polling. Only the controller needs a formatted connection list.
use crate::{Engine, control};
use meow_common::{AdapterType, ConnType, Metadata, Network, Proxy};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use smol_str::SmolStr;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Notify;

#[derive(Default)]
pub struct Counter {
    total: Arc<AtomicU64>,
    pub local: AtomicU64,
}
impl Counter {
    fn new(total: Arc<AtomicU64>) -> Self {
        Self {
            total,
            local: 0.into(),
        }
    }
    pub fn add(&self, n: usize) {
        self.local.fetch_add(n as u64, Relaxed);
        self.total.fetch_add(n as u64, Relaxed);
    }
}
#[derive(Default)]
pub struct Table {
    pub up: Arc<AtomicU64>,
    pub down: Arc<AtomicU64>,
    serial: AtomicU64,
    connections: Mutex<HashMap<u64, Arc<Entry>>>,
}
pub struct Entry {
    id: u64,
    start: OffsetDateTime,
    pub up: Counter,
    pub down: Counter,
    cancel: Notify,
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    sport: u16,
    dport: u16,
    network: Network,
    kind: ConnType,
    mode: meow_common::DnsMode,
    host: SmolStr,
    process: SmolStr,
    details: Option<Box<Details>>,
    chains: Mutex<Chain>,
    rule: SmolStr,
    payload: SmolStr,
}
// TUN flows with no process lookup need only a nullable pointer. Never
// retain the accepted listener or any passwords in the connection table.
struct Details {
    sniff_host: SmolStr,
    path: SmolStr,
    uid: u32,
    ip: Option<IpAddr>,
    port: u16,
    name: SmolStr,
    user: Option<SmolStr>,
    special: Option<Arc<meow_common::InboundRouteOverride>>,
}
// Most leaf flows have just one short name. They need no heap allocation
// and no dial watch. A group starts with its target name and publishes the
// actual committed hops together when dialing succeeds.
enum Chain {
    Single(SmolStr),
    Hops(Box<[SmolStr]>),
}
impl Chain {
    fn names(&self) -> &[SmolStr] {
        match self {
            Self::Single(name) => std::slice::from_ref(name),
            Self::Hops(names) => names,
        }
    }
    fn from_hops(engine: &Engine, target: &dyn Proxy, hops: &[Arc<dyn Proxy>]) -> Self {
        let mut names = Vec::with_capacity(hops.len() + 1);
        let mut relay = false;
        let mut first = true;
        for hop in std::iter::once(target).chain(hops.iter().map(Arc::as_ref)) {
            names.push(SmolStr::new(hop.name()));
            // Relay applies an injected dialer only on its first physical hop.
            if (!relay || first) && hop.has_configured_dialer() {
                let mut next = hop.dialer_front();
                while let Some(front) = next {
                    if names.len() >= 64 || names.iter().any(|n| n == front.name()) {
                        break;
                    }
                    names.push(SmolStr::new(front.name()));
                    // Never substitute the first live balancer member for
                    // the actual (unobserved) choice of a front-hop group.
                    if matches!(
                        front.adapter_type(),
                        AdapterType::LoadBalance | AdapterType::Relay
                    ) {
                        break;
                    }
                    next = front.dialer_front().or_else(|| {
                        front
                            .current()
                            .and_then(|name| engine.map.get(name.as_str()).cloned())
                    });
                }
            }
            if relay {
                first = false;
            }
            if hop.adapter_type() == AdapterType::Relay {
                relay = true;
            }
        }
        names.reverse();
        Self::Hops(names.into_boxed_slice())
    }
}
pub struct Guard(Arc<Table>, Arc<Entry>);
impl std::ops::Deref for Guard {
    type Target = Entry;
    fn deref(&self) -> &Entry {
        &self.1
    }
}
impl Guard {
    pub fn entry(&self) -> Arc<Entry> {
        self.1.clone()
    }
    pub async fn dial<T>(
        &self,
        engine: &Engine,
        proxy: &dyn Proxy,
        dial: impl Future<Output = meow_common::Result<T>>,
    ) -> meow_common::Result<T> {
        if proxy.group_display().is_none() {
            return dial.await;
        }
        let (result, hops) = meow_proxy::group::watch_dial_chain(dial).await;
        if result.is_ok() && !hops.is_empty() {
            let chain = Chain::from_hops(engine, proxy, &hops);
            *self.chains.lock().unwrap() = chain;
        }
        result
    }
    pub async fn cancelled(&self) {
        self.cancel.notified().await
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.connections.lock().unwrap().remove(&self.id);
        control::log("debug", || {
            format!("[{}] connection {} closed", self.network, self.id)
        })
    }
}
impl Table {
    pub fn track(
        self: &Arc<Self>,
        engine: &Engine,
        p: &dyn Proxy,
        m: &Metadata,
        rule: (&str, &str),
        ingress: Option<&crate::listeners::Ingress>,
    ) -> Guard {
        let chains = if p.has_configured_dialer() {
            Chain::from_hops(engine, p, &[])
        } else {
            Chain::Single(SmolStr::new(p.name()))
        };
        let id = self.serial.fetch_add(1, Relaxed) + 1;
        let entry = Arc::new(Entry {
            id,
            start: OffsetDateTime::now_utc(),
            up: Counter::new(self.up.clone()),
            down: Counter::new(self.down.clone()),
            cancel: Notify::new(),
            src: m.src_ip,
            dst: m.dst_ip,
            sport: m.src_port,
            dport: m.dst_port,
            network: m.network,
            kind: m.conn_type,
            mode: m.dns_mode,
            host: m.host.clone(),
            process: m.process.clone(),
            details: (ingress.is_some()
                || m.uid.is_some()
                || !m.process_path.is_empty()
                || !m.sniff_host.is_empty())
            .then(|| {
                Box::new(Details {
                    sniff_host: m.sniff_host.clone(),
                    path: m.process_path.clone(),
                    uid: m.uid.unwrap_or_default(),
                    ip: ingress.map(|v| v.local_ip),
                    port: m.in_port,
                    name: m.in_name.clone(),
                    user: m.in_user.clone(),
                    special: m.special_route.clone(),
                })
            }),
            chains: Mutex::new(chains),
            rule: rule.0.into(),
            payload: rule.1.into(),
        });
        self.connections.lock().unwrap().insert(id, entry.clone());
        control::log("info", || {
            format!(
                "[{}] {}:{} -> {}:{} using {}",
                m.network,
                m.src_ip.map(|a| a.to_string()).unwrap_or_default(),
                m.src_port,
                if m.host.is_empty() {
                    m.dst_ip.map(|v| v.to_string()).unwrap_or_default()
                } else {
                    m.host.to_string()
                },
                m.dst_port,
                p.name()
            )
        });
        Guard(self.clone(), entry)
    }
    pub fn close(&self, id: &str) -> bool {
        let Ok(id) = id.parse::<u64>() else {
            return false;
        };
        if let Some(e) = self.connections.lock().unwrap().get(&id) {
            e.cancel.notify_one();
            true
        } else {
            false
        }
    }
    pub fn close_all(&self) {
        for e in self.connections.lock().unwrap().values() {
            e.cancel.notify_one()
        }
    }
    pub fn get(&self, id: &str) -> Option<Row> {
        let id = id.parse::<u64>().ok()?;
        self.connections.lock().unwrap().get(&id).cloned().map(Row)
    }
    pub fn snapshot(&self, memory: Option<u64>) -> Snapshot {
        // Only take references while holding the registration lock. Encode
        // directly to the HTTP/WS output, without a DOM for every connection.
        let connections = self
            .connections
            .lock()
            .unwrap()
            .values()
            .cloned()
            .map(Row)
            .collect();
        Snapshot {
            upload_total: self.up.load(Relaxed),
            download_total: self.down.load(Relaxed),
            memory,
            connections,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    upload_total: u64,
    download_total: u64,
    memory: Option<u64>,
    connections: Vec<Row>,
}
pub struct Row(Arc<Entry>);
struct Fmt<T>(T);
impl<T: std::fmt::Display> Serialize for Fmt<T> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.collect_str(&self.0)
    }
}
struct Meta<'a>(&'a Entry);
impl Serialize for Meta<'_> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let e = self.0;
        let mut m = out.serialize_struct("Metadata", 19)?;
        m.serialize_field("network", &Fmt(e.network))?;
        m.serialize_field("type", &Fmt(e.kind))?;
        for (key, ip) in [("sourceIP", e.src), ("destinationIP", e.dst)] {
            if let Some(ip) = ip {
                m.serialize_field(key, &ip)?
            } else {
                m.serialize_field(key, "")?
            }
        }
        m.serialize_field("sourcePort", &Fmt(e.sport))?;
        m.serialize_field("destinationPort", &Fmt(e.dport))?;
        m.serialize_field("host", &e.host)?;
        m.serialize_field("dnsMode", &Fmt(e.mode))?;
        m.serialize_field("process", &e.process)?;
        let d = e.details.as_deref();
        let route = d.and_then(|v| v.special.as_deref());
        m.serialize_field("uid", &d.map_or(0, |v| v.uid))?;
        m.serialize_field("processPath", d.map_or("", |v| v.path.as_str()))?;
        m.serialize_field("inboundPort", &Fmt(d.map_or(0, |v| v.port)))?;
        if let Some(ip) = d.and_then(|v| v.ip) {
            m.serialize_field("inboundIP", &ip)?;
        } else {
            m.serialize_field("inboundIP", "")?;
        }
        m.serialize_field("inboundName", d.map_or("", |v| v.name.as_str()))?;
        m.serialize_field(
            "inboundUser",
            d.and_then(|v| v.user.as_deref()).unwrap_or_default(),
        )?;
        m.serialize_field(
            "specialProxy",
            route.and_then(|v| v.proxy.as_deref()).unwrap_or_default(),
        )?;
        m.serialize_field(
            "specialRules",
            route.and_then(|v| v.rule.as_deref()).unwrap_or_default(),
        )?;
        m.serialize_field("sniffHost", d.map_or("", |v| v.sniff_host.as_str()))?;
        m.serialize_field("remoteDestination", "")?;
        m.end()
    }
}
impl Serialize for Row {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let e = &*self.0;
        let mut m = out.serialize_struct("Connection", 9)?;
        m.serialize_field("id", &Fmt(e.id))?;
        m.serialize_field("start", &e.start.format(&Rfc3339).unwrap_or_default())?;
        m.serialize_field("metadata", &Meta(e))?;
        m.serialize_field("upload", &e.up.local.load(Relaxed))?;
        m.serialize_field("download", &e.down.local.load(Relaxed))?;
        m.serialize_field("chains", e.chains.lock().unwrap().names())?;
        m.serialize_field("rule", &e.rule)?;
        m.serialize_field("rulePayload", &e.payload)?;
        m.serialize_field("providerChains", &[0u8; 0])?;
        m.end()
    }
}
