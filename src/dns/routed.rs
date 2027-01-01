//! Rule-routed DNS owns neither the routing graph nor a fallback to the system.
//! An upstream hostname is resolved on a separate bootstrap pool before the
//! rule scan. A per-generation weak pointer prevents a resolver/engine cycle.
use crate::{
    Engine,
    rules::{Decision, Query},
};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Network, Proxy, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result, canonical_socket_addr,
};
use meow_dns::{RESPECT_RULES_PROXY, Resolver};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock, Weak, atomic::Ordering},
};

pub(crate) struct Router {
    pub engine: OnceLock<Weak<Engine>>,
    bootstrap: Option<Arc<Resolver>>,
    health: ProxyHealth,
}

impl Router {
    pub fn new(bootstrap: Option<Arc<Resolver>>) -> Self {
        Self {
            engine: OnceLock::new(),
            bootstrap,
            health: ProxyHealth::new(),
        }
    }
    async fn target(
        &self,
        m: &Metadata,
    ) -> Result<(Arc<Engine>, Arc<dyn Proxy>, Metadata, SocketAddr)> {
        let error = || MeowError::Dns("DNS upstream is not routable".into());
        let engine = self
            .engine
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(error)?;
        let ip = match m.dst_ip.filter(|addr| !addr.is_unspecified()) {
            Some(ip) => ip,
            None => self
                .bootstrap
                .as_ref()
                .ok_or_else(error)?
                .resolve_ip_for_proxy_server(&m.host)
                .await?
                .ok_or_else(error)?,
        }
        .to_canonical();
        if ip.is_unspecified()
            || engine.resolver.in_fake_ip_range(ip)
            || (ip.is_loopback() && engine.ports.contains(&m.dst_port))
        {
            return Err(error());
        }
        let target = match engine.mode.load(Ordering::Relaxed) {
            1 => "GLOBAL",
            2 => "DIRECT",
            _ => {
                let source = m
                    .src_ip
                    .map(|ip| ip.to_canonical())
                    .filter(|ip| !ip.is_unspecified());
                let q = Query {
                    host: &m.host,
                    ips: std::slice::from_ref(&ip),
                    resolved: false,
                    port: m.dst_port,
                    udp: m.network == Network::Udp,
                    process: Some(""),
                    inbound: Some(m.conn_type),
                    src_ips: source.as_slice(),
                    src_port: if source.is_some() { m.src_port } else { 0 },
                    ..Default::default()
                };
                match engine.decide_route(&engine.rules, &q, false).0 {
                    Decision::Route(t) => t,
                    Decision::Miss => "DIRECT",
                    _ => return Err(error()),
                }
            }
        };
        let proxy = engine.map.get(target).cloned().ok_or_else(error)?;
        engine.providers.touch(target);
        let mut meta = m.clone();
        meta.dst_ip = Some(ip);
        // Locally resolved exits must not call their normal DNS resolver again.
        // Leave names intact for transports that delegate them to a remote peer.
        meta.host = Default::default();
        let adapter: Arc<dyn ProxyAdapter> = proxy.clone();
        if !meow_common::terminal_is_local(&adapter, &meta) {
            meta.host = m.host.clone();
        }
        Ok((engine, proxy, meta, SocketAddr::new(ip, m.dst_port)))
    }
}

#[async_trait]
impl ProxyAdapter for Router {
    fn name(&self) -> &str {
        RESPECT_RULES_PROXY
    }
    fn addr(&self) -> &str {
        ""
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Direct
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let (_generation, proxy, target, _) = self.target(m).await?;
        proxy.dial_tcp(&target).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let (_generation, proxy, target, peer) = self.target(m).await?;
        let inner = proxy.dial_udp(&target).await?;
        Ok(Box::new(Pinned { inner, peer }))
    }
}
impl Proxy for Router {
    fn alive(&self) -> bool {
        true
    }
    fn alive_for_url(&self, _: &str) -> bool {
        true
    }
    fn last_delay(&self) -> u16 {
        0
    }
    fn last_delay_for_url(&self, _: &str) -> u16 {
        0
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

// The DNS client's advisory address can be unspecified for a named upstream.
// Never accept a datagram from another sender on an unconnected DIRECT socket.
struct Pinned {
    inner: Box<dyn ProxyPacketConn>,
    peer: SocketAddr,
}
#[async_trait]
impl ProxyPacketConn for Pinned {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, from) = self.inner.read_packet(buf).await?;
            let from = canonical_socket_addr(from);
            if from == self.peer
                || (self.inner.udp_target_is_delegated() && from.port() == self.peer.port())
            {
                return Ok((n, self.peer));
            }
        }
    }
    async fn write_packet(&self, buf: &[u8], _: &SocketAddr) -> Result<usize> {
        self.inner.write_packet(buf, &self.peer).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn close(&self) -> Result<()> {
        self.inner.close()
    }
    fn local_udp_destination(&self, _: SocketAddr) -> Option<SocketAddr> {
        Some(self.peer)
    }
    fn udp_target_is_delegated(&self) -> bool {
        self.inner.udp_target_is_delegated()
    }
}
