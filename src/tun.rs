//! Desktop TUN ingress. Validation never opens a device or changes routes.
//! The compatibility spelling `mixed` uses lwIP for both TCP and UDP.
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

// The stack already handed us an owned packet. Avoid an IP-to-string
// conversion, copy, task spawn and semaphore round trip for local answers.
// Upstream traffic and blocking answer hooks still have the existing limit.
fn hijack_udp_dns(
    engine: &crate::Engine,
    packet: Vec<u8>,
    send: impl FnOnce(Vec<u8>) + Send + 'static,
) {
    use meow_dns::{DnsServer, LocalAnswer};
    match DnsServer::try_answer_local(&packet, &engine.resolver) {
        LocalAnswer::Drop => {}
        LocalAnswer::Answer(answer) => {
            if let Some(work) = answer.hook {
                if let Ok(permit) = engine.dns_limit.clone().try_acquire_owned() {
                    tokio::task::spawn_blocking(move || {
                        let _hold = permit;
                        work.run();
                        send(answer.response);
                    });
                }
            } else {
                send(answer.response);
            }
        }
        LocalAnswer::Upstream => {
            let Ok(permit) = engine.dns_limit.clone().try_acquire_owned() else {
                return;
            };
            let resolver = engine.resolver.clone();
            tokio::spawn(async move {
                let _hold = permit;
                if let Ok(bytes) = DnsServer::handle_query(&packet, &resolver).await {
                    send(bytes);
                }
            });
        }
    }
}

use std::sync::atomic::{AtomicU32, Ordering};

// A manual-route predecessor still owns a kernel peer host route. Ignore
// only this live device in the preflight that stages automatic routing.
static ACTIVE_INDEX: AtomicU32 = AtomicU32::new(0);

#[cfg(windows)]
pub(crate) fn active_index() -> u32 {
    ACTIVE_INDEX.load(Ordering::Acquire)
}

#[cfg(windows)]
pub(crate) async fn wait_for_removal(cfg: &Config, index: u32) {
    // A cancelled receive can still own Wintun through an Arc on its I/O
    // worker. Wait only for our previous index. Never open or remove a device
    // that was created by a different owner while the driver was detaching.
    if index == 0 {
        return;
    }
    let name = if cfg.device.is_empty() {
        "Seoto"
    } else {
        &cfg.device
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
    let mut delay = 10;
    loop {
        let present = meow_common::outbound_iface::interface_index(name)
            .ok()
            .flatten();
        let routed = route_manager::RouteManager::new()
            .and_then(|mut m| m.list())
            .is_ok_and(|routes| routes.iter().any(|r| r.if_index() == Some(index)));
        if present != Some(index) && !routed {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            eprintln!("Windows is still removing the previous TUN interface");
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        delay = (delay * 2).min(250);
    }
}

struct DeviceRegistration;

impl Drop for DeviceRegistration {
    fn drop(&mut self) {
        ACTIVE_INDEX.store(0, Ordering::Release);
    }
}

#[cfg(target_os = "macos")]
mod network;

#[cfg(target_os = "macos")]
mod receive;

#[cfg(not(target_os = "macos"))]
mod desktop;
mod ipv6;
mod routes;

const UTUN_PREFIX: u8 = 30;
const DEFAULT_LOCAL: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

fn stack_name<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let mut value = String::deserialize(deserializer)?;
    if ["mixed", "lwip", "system", "gvisor", "mips"]
        .iter()
        .any(|name| value.eq_ignore_ascii_case(name))
    {
        value.make_ascii_lowercase();
    }
    Ok(value)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, rename_all = "kebab-case")]
pub struct Config {
    #[serde(skip)]
    pub omitted: [bool; 3],
    /// Set only when the parent explicitly handed us this device on the CLI.
    #[serde(skip)]
    inherited_fd: Option<i32>,
    #[serde(skip)]
    pub(crate) ebbline: bool,
    pub enable: bool,
    /// Filled only by the validated enclosing profile, never by a request.
    #[serde(skip)]
    pub fake_pool: Option<ipnet::Ipv4Net>,
    pub device: String,
    #[serde(deserialize_with = "stack_name")]
    pub stack: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub strict_route: bool,
    pub recvmsgx: bool,
    pub processors_per_channel: u32,
    pub inet4_address: Option<Vec<ipnet::Ipv4Net>>,
    pub inet6_address: Option<Vec<ipnet::Ipv6Net>>,
    pub mtu: u16,
    /// Clash uses seconds. Internally we keep the subsecond packet timestamp.
    pub udp_timeout: u64,
    pub dns_hijack: Vec<String>,
    pub dns_mode: String,
    #[serde(alias = "inet4-route-address")]
    pub route_address: Vec<String>,
    #[serde(alias = "inet4-route-exclude-address")]
    pub route_exclude_address: Vec<String>,
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            omitted: [false; 3],
            inherited_fd: None,
            ebbline: false,
            enable: false,
            fake_pool: None,
            device: String::new(),
            stack: "mixed".into(),
            auto_route: false,
            auto_detect_interface: true,
            strict_route: false,
            recvmsgx: true,
            processors_per_channel: 1,
            inet4_address: None,
            inet6_address: None,
            mtu: 1500,
            udp_timeout: crate::udp::IDLE_TIMEOUT.as_secs(),
            dns_hijack: Vec::new(),
            dns_mode: String::new(),
            route_address: Vec::new(),
            route_exclude_address: Vec::new(),
            extra: Default::default(),
        }
    }
}

pub(crate) fn omitted() -> Config {
    Config {
        omitted: [true; 3],
        ..Default::default()
    }
}

// Keep per-key presence until parse_for selects the native or compatibility
// defaults. In particular, an explicit false and an empty list are choices.
pub(crate) fn from_profile<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Config, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    let omitted = ["auto-route", "dns-hijack", "stack"].map(|k| value.get(k).is_none());
    let mut config: Config = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
    config.omitted = omitted;
    Ok(config)
}

impl Config {
    /// A profile or a controller request alone cannot nominate an open file
    /// descriptor, nor can a reload switch a leased device to automatic routing.
    #[cfg(target_os = "macos")]
    pub(crate) fn inherit(&mut self, fd: i32) -> Result<()> {
        ensure!(
            fd >= 3
                && self.enable
                && !self.auto_route
                && self
                    .extra
                    .get("file-descriptor")
                    .and_then(serde_json::Value::as_i64)
                    == Some(i64::from(fd)),
            "--tun-fd requires a matching enabled tun.file-descriptor and auto-route: false"
        );
        self.extra.remove("file-descriptor");
        self.inherited_fd = Some(fd);
        Ok(())
    }

    /// Apply the file's IPv6 setting before any controller overrides. An
    /// explicit later PATCH may still prepare a disabled device's addresses.
    pub(crate) fn file_addresses(&mut self, ipv6: bool) {
        if !ipv6 {
            self.inet6_address = None;
        } else if self.inet6_address.is_none() {
            self.inet6_address = Some(vec!["fdfe:dcba:9876::1/126".parse().unwrap()]);
        }
    }

    // The gVisor worker count and Darwin's inactive strict-route option
    // have no effect on this lwIP instance. Keep them for the controller
    // without taking down an active device on a metadata-only change.
    pub(crate) fn same_device(&self, other: &Self) -> bool {
        if self.processors_per_channel == other.processors_per_channel
            && self.strict_route == other.strict_route
        {
            return self == other;
        }
        *self
            == Self {
                processors_per_channel: self.processors_per_channel,
                strict_route: self.strict_route,
                ..other.clone()
            }
    }

    // The controller reports the fixed utun address and the absence of an
    // external descriptor. Normalize their round trip before comparing
    // generations, so GET -> PATCH does not recreate an active tunnel.
    pub(crate) fn normalize(&mut self) {
        if self.inet6_address.as_ref().is_some_and(Vec::is_empty) {
            self.inet6_address = None;
        }
        if self
            .extra
            .get("file-descriptor")
            .and_then(serde_json::Value::as_u64)
            == Some(0)
        {
            self.extra.remove("file-descriptor");
        }
        if self.inet4_address.as_deref().is_some_and(|v| {
            v.is_empty() || v == [ipnet::Ipv4Net::new_assert(DEFAULT_LOCAL, UTUN_PREFIX)]
        }) {
            self.inet4_address = None;
        }
    }

    fn endpoint(&self) -> Result<Ipv4Addr> {
        let Some(nets) = &self.inet4_address else {
            return Ok(DEFAULT_LOCAL);
        };
        let [net] = nets.as_slice() else {
            bail!("expected one IPv4 TUN address")
        };
        let ip = net.addr();
        ensure!(
            net.prefix_len() == UTUN_PREFIX && u32::from(ip) & 3 == 1,
            "TUN requires the first host of an IPv4 /30"
        );
        if ip != DEFAULT_LOCAL {
            ensure!(
                !self.auto_route
                    && (ip.is_private()
                        || ip.is_documentation()
                        || matches!(ip.octets(), [198, 18 | 19, _, _])),
                "custom TUN addresses require a private, documentation or benchmarking /30 and manual routing"
            );
        }
        Ok(ip)
    }

    fn local_network() -> serde_json::Value {
        serde_json::json!([format!("{DEFAULT_LOCAL}/{UTUN_PREFIX}")])
    }

    pub(crate) fn public_view(&self) -> serde_json::Value {
        // Keep unknown input only for validation on a later enable. It
        // cannot describe a supported feature and may contain private data.
        let mut view = serde_json::to_value(self).expect("TUN config is serializable");
        if let Some(map) = view.as_object_mut() {
            for key in self.extra.keys() {
                map.remove(key);
            }
            for (key, omit) in [
                ("inet6-address", self.inet6_address.is_none()),
                ("processors-per-channel", self.processors_per_channel == 0),
                ("recvmsgx", !self.recvmsgx),
                ("strict-route", !self.strict_route),
                ("route-address", self.route_address.is_empty()),
                (
                    "route-exclude-address",
                    self.route_exclude_address.is_empty(),
                ),
            ] {
                if omit {
                    map.remove(key);
                }
            }
        }
        view["stack"] = match self.stack.as_str() {
            "mixed" => "Mixed",
            "system" => "System",
            "gvisor" => "gVisor",
            "mips" => "Mips",
            name => name,
        }
        .into();
        view["file-descriptor"] = self.inherited_fd.unwrap_or(0).into();
        if self.inet4_address.is_none() {
            view["inet4-address"] = Self::local_network();
        }
        view
    }
}

struct Hijack {
    tcp: Option<bool>,
    address: Option<std::net::IpAddr>,
}

impl Hijack {
    fn parse(value: &str) -> Result<Self> {
        let (tcp, endpoint) = match value.split_once("://") {
            Some(("tcp", s)) => (Some(true), s),
            Some(("udp", s)) => (Some(false), s),
            Some(_) => bail!("tun.dns-hijack requires UDP or TCP"),
            None => (None, value),
        };
        let host = endpoint
            .strip_suffix(":53")
            .context("tun.dns-hijack requires port 53")?;
        let address = match host {
            "any" | "0.0.0.0" => None,
            _ if host.starts_with('[') && host.ends_with(']') => {
                Some(std::net::IpAddr::V6(host[1..host.len() - 1].parse()?))
            }
            _ => Some(
                host.parse()
                    .context("tun.dns-hijack requires any or an IP address")?,
            ),
        };
        Ok(Self { tcp, address })
    }

    fn covers(&self, tcp: bool, dst: SocketAddr) -> bool {
        dst.port() == 53
            && self.tcp.is_none_or(|t| t == tcp)
            && self.address.is_none_or(|a| {
                dst.ip() == a || (a.is_unspecified() && a.is_ipv6() == dst.is_ipv6())
            })
    }
}

#[cfg(not(target_os = "macos"))]
fn device_name(name: &str) -> bool {
    let max = if cfg!(windows) { 128 } else { 15 };
    !name.is_empty()
        && name.len() <= max
        && !matches!(name, "." | "..")
        && name.chars().all(|c| {
            c.is_alphanumeric() || matches!(c, '-' | '_' | '.') || cfg!(windows) && c == ' '
        })
}

#[cfg(target_os = "macos")]
fn device_name(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|id| {
        id.parse::<u32>()
            .is_ok_and(|n| n < u32::MAX && n.to_string() == id)
    })
}

/// Verify the parent's socket before any use as a device. Keep the original
/// open for the lifetime of the process, including rollback after a reload.
#[cfg(target_os = "macos")]
pub(crate) fn check_inherited(fd: i32) -> Result<()> {
    const SYSPROTO_CONTROL: i32 = 2;
    const UTUN_OPT_IFNAME: i32 = 2;
    let mut name = [0u8; libc::IFNAMSIZ];
    let mut len = name.len() as libc::socklen_t;
    // SAFETY: the kernel checks the fd and writes at most len bytes to name.
    let result = unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    ensure!(
        result == 0
            && std::ffi::CStr::from_bytes_until_nul(&name)
                .ok()
                .and_then(|s| s.to_str().ok())
                .is_some_and(device_name),
        "expected an inherited macOS utun socket"
    );
    // SAFETY: set the descriptor flag only on the checked inherited socket.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub fn validate(config: &Config) -> Result<()> {
    // Validate explicit input even if isolation has suppressed this TUN.
    ensure!(
        (1..=meow_common::MAX_DURATION_SECS).contains(&config.udp_timeout),
        "tun.udp-timeout must be between 1 and {} seconds",
        meow_common::MAX_DURATION_SECS
    );
    if !config.enable {
        return Ok(());
    }
    config.endpoint()?;
    ensure!(
        config.extra.is_empty(),
        "unsupported tun configuration field"
    );
    ensure!(
        config.device.is_empty() || device_name(&config.device),
        "invalid TUN device name for this operating system"
    );
    ensure!(config.mtu >= 1280, "tun.mtu must be at least 1280");
    ensure!(
        matches!(config.stack.as_str(), "mixed" | "lwip"),
        "only tun.stack mixed and lwip are supported"
    );
    ipv6::address(config)?;
    ipv6::plan(config)?;
    ensure!(
        config.dns_mode.is_empty(),
        "configure DNS interception using tun.dns-hijack"
    );
    ensure!(
        !config.auto_route || config.auto_detect_interface,
        "tun.auto-route requires auto-detect-interface"
    );
    for entry in &config.dns_hijack {
        Hijack::parse(entry)?;
    }
    routes::plan(
        &config.route_address,
        &config.route_exclude_address,
        config.fake_pool.filter(|_| config.auto_route),
    )?;
    Ok(())
}

/// Hold across engine startup so sockets already in pools when the routes
/// appear are subject to the same IP_BOUND_IF policy as subsequent dials.
pub fn prepare(config: &Config) -> Result<Option<meow_common::OutboundIfaceGuard>> {
    validate(config)?;
    if config.enable && (config.auto_route || config.ebbline) {
        let physical = if config.ebbline {
            routes::leased_uplink()?
        } else {
            routes::physical(ACTIVE_INDEX.load(Ordering::Acquire), config.fake_pool)?
        };
        let guard = meow_common::install_outbound_interface(&physical.name)
            .context("cannot bind proxy sockets to the physical interface")?;
        return Ok(Some(guard));
    }
    Ok(None)
}

/// A dropped requester cancels activation. On failure all local guards
/// unwind before the caller receives Err and can restore the preceding TUN.
pub async fn run(
    config: Config,
    runtime: Arc<crate::runtime::Runtime>,
    ready: oneshot::Sender<Result<()>>,
    activate: oneshot::Receiver<()>,
) -> Result<()> {
    let mut ready = Some(ready);
    let result = serve(config, runtime, &mut ready, activate).await;
    if let (Some(sender), Err(err)) = (ready, &result) {
        let _ = sender.send(Err(anyhow::anyhow!("{err:#}")));
    }
    result
}

fn wants_system_dns(config: &Config, rules: &[Hijack]) -> bool {
    config.auto_route
        && config.fake_pool.is_some()
        && [true, false].into_iter().all(|tcp| {
            rules
                .iter()
                .any(|h| h.address.is_none() && h.tcp.is_none_or(|t| t == tcp))
        })
}

// The /30 local endpoint, peer and network/broadcast addresses cannot be
// proxied safely. Port 53 interception takes precedence for the utun peer.
fn admissible_on(dst: SocketAddr, dns: bool, local: Ipv4Addr) -> bool {
    let ip = match dst.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(ip) => {
            return !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none();
        }
    };
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && (dns || u32::from(ip) & !3 != u32::from(local) & !3)
}

async fn wait_previous(mut prior: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    // Never consume or clear the shared barrier on cancellation or timeout.
    // A lost sender without an acknowledged teardown is not safe to reuse.
    let _done = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        prior.wait_for(|finished| *finished),
    )
    .await
    .context("timed out waiting for previous lwIP core")?
    .context("previous lwIP core exited without teardown")?;
    Ok(())
}

async fn serve(
    config: Config,
    runtime: Arc<crate::runtime::Runtime>,
    ready: &mut Option<oneshot::Sender<Result<()>>>,
    activate: oneshot::Receiver<()>,
) -> Result<()> {
    use futures::StreamExt;
    #[cfg(target_os = "macos")]
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "macos")]
    use tokio::io::{Interest, unix::AsyncFd};
    use tokio::sync::{Mutex, watch};

    ensure!(config.enable, "TUN is disabled");
    ensure!(!cfg!(test), "opening a TUN is disabled in unit tests");
    validate(&config)?;
    // lwIP has process-global state. Wait for the previous generation's
    // core_done after cancellation before touching the same PCB lists.
    static LAST: Mutex<Option<watch::Receiver<bool>>> = Mutex::const_new(None);
    let mut owner = LAST.lock().await;
    if let Some(previous) = owner.clone() {
        wait_previous(previous).await?;
    }
    ensure!(
        ready.as_ref().is_some_and(|tx| !tx.is_closed()),
        "TUN startup cancelled"
    );
    let mut binding = prepare(&config)?;
    let local = config.endpoint()?;
    let peer = Ipv4Addr::from(u32::from(local) + 1);
    if !config.auto_route && config.inherited_fd.is_none() {
        routes::ensure_manual_device_available(ipnet::Ipv4Net::new(local, UTUN_PREFIX)?.trunc())?;
    }
    let hijack = config
        .dns_hijack
        .iter()
        .map(|s| Hijack::parse(s))
        .collect::<Result<Vec<_>>>()?;
    let local6 = ipv6::address(&config)?;
    let mut builder = tun_rs::DeviceBuilder::new()
        .mtu(config.mtu)
        .ipv4(
            local,
            UTUN_PREFIX,
            cfg!(target_os = "macos").then_some(peer),
        )
        .enable(true);
    if let Some(net) = local6 {
        builder = builder.ipv6(net.addr(), net.prefix_len());
    }
    #[cfg(target_os = "macos")]
    let device = {
        let device = if let Some(fd) = config.inherited_fd {
            // SAFETY: check_inherited validated this process-lifetime socket
            // before startup. Each generation owns only its own duplicate.
            let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            if copy < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: copy is an open, exclusively owned utun descriptor.
            unsafe { tun_rs::SyncDevice::from_fd(copy)? }
        } else {
            builder = builder.associate_route(false).packet_information(false);
            if !config.device.is_empty() {
                builder = builder.name(&config.device);
            }
            builder.build_sync().context("cannot create macOS utun")?
        };
        device.set_nonblocking(true)?;
        device
    };
    #[cfg(not(target_os = "macos"))]
    let device = desktop::create(builder, &config.device)?;
    let name = device.name()?;
    ensure!(
        device_name(&name) && (config.device.is_empty() || config.device == name),
        "unexpected utun interface name"
    );

    let (stack, mut tcp, udp) = lwip::NetStack::with_mtu(config.mtu)?;
    *owner = Some(stack.core_done());
    drop(owner);
    let index = device.if_index()?;
    ensure!(index != 0, "utun has no interface index");
    // SAFETY: SyncDevice owns the nonblocking descriptor. It stays open and
    // unchanged until AsyncFd removes its registration.
    #[cfg(target_os = "macos")]
    let device = unsafe { AsyncFd::register(device) }.map_err(|e| e.into_parts().1)?;
    ACTIVE_INDEX.store(index, Ordering::Release);
    let _registration = DeviceRegistration;
    let (mut input, mut output) = stack.into_packet_io()?;
    let (sender, mut datagrams) = lwip::UdpSocket::split(udp);
    let sender = Arc::new(sender);
    let udp_timeout = std::time::Duration::from_secs(config.udp_timeout);
    let mut flows = crate::udp::Flows::new(runtime.clone()).with_udp_timeout(udp_timeout);
    let mut tasks = tokio::task::JoinSet::new();

    // Drop order matters. Remove owned routes before dropping the device and
    // the physical-interface binding, including on cancellation or setup error.
    let owned = if let Some(guard) = binding.as_ref().filter(|_| config.auto_route) {
        Some(routes::install(
            index,
            &config.route_address,
            &config.route_exclude_address,
            config.fake_pool,
            guard.interface(),
        )?)
    } else {
        None
    };
    let owned6 = if config.auto_route {
        Some(ipv6::Owned::install(index, &config)?)
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    let mut monitor = (config.auto_route || config.ebbline)
        .then(network::Monitor::new)
        .transpose()?;
    #[cfg(not(target_os = "macos"))]
    let monitor = config
        .auto_route
        .then(route_manager::AsyncRouteListener::new)
        .transpose()?;
    if wants_system_dns(&config, &hijack) {
        #[cfg(target_os = "macos")]
        if let Some(m) = &mut monitor {
            m.publish_dns()?;
        }
        #[cfg(not(target_os = "macos"))]
        desktop::publish_dns(&device, peer)?;
    }
    let mut link = if config.ebbline {
        Some(routes::leased_uplink()?)
    } else {
        owned.as_ref().map(|r| r.verify()).transpose()?
    };
    if let (Some(guard), Some(current)) = (&binding, &link) {
        ensure!(
            guard.interface() == current.name,
            "default interface changed before activation"
        );
        guard.commit();
    }
    ready
        .take()
        .context("missing TUN startup receiver")?
        .send(Ok(()))
        .map_err(|_| anyhow::anyhow!("TUN startup cancelled"))?;
    // The caller commits providers and publishes the candidate engine after
    // readiness. Do not dispatch a first packet through the previous graph.
    activate.await.context("TUN activation cancelled")?;

    // Independent directions let lwIP keep draining egress even while the
    // bounded ingress queue or a write to utun applies backpressure.
    #[cfg(target_os = "macos")]
    let ingress = async {
        let mut reader = receive::Reader::new(config.recvmsgx);
        let mtu = usize::from(config.mtu);
        loop {
            let page = input.buffer_page();
            let received = device
                .async_io(Interest::READABLE, |dev| {
                    let fd = dev.as_raw_fd();
                    reader.read(fd, page, mtu, |buf| receive::single(fd, buf))
                })
                .await;
            let batch = match received {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(anyhow::Error::from(e).context("reading utun")),
                Ok(batch) => batch,
            };
            for &len in batch.lengths() {
                input.submit(len).await?;
            }
        }
    };
    #[cfg(not(target_os = "macos"))]
    let ingress = async {
        loop {
            let n = match device.recv(input.buffer()).await {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(anyhow::Error::from(e).context("reading TUN")),
                Ok(n) => n,
            };
            ensure!(n > 0, "TUN closed");
            input.submit(n).await?;
        }
    };
    let egress = async {
        while let Some(bytes) = output.recv().await {
            #[cfg(target_os = "macos")]
            let n = device
                .async_io(Interest::WRITABLE, |dev| dev.send(&bytes))
                .await?;
            #[cfg(not(target_os = "macos"))]
            let n = device.send(&bytes).await?;
            ensure!(n == bytes.len(), "short TUN packet write");
        }
        bail!("lwIP stopped")
    };
    let dispatch = async {
        // Keep the notification future alive across packet arrivals: dropping
        // the debounce sleep on every packet could lose the only link event.
        #[cfg(target_os = "macos")]
        let changed = futures::stream::repeat_with(|| async {
            if config.inherited_fd.is_some() && !config.ebbline {
                runtime.leased_uplink.notified().await;
            } else {
                network::changed_network().await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .then(|f| f);
        #[cfg(not(target_os = "macos"))]
        let changed = futures::stream::unfold(monitor, |mut monitor| async move {
            let result = desktop::changed_network(&mut monitor).await;
            Some((result, monitor))
        });
        tokio::pin!(changed);
        loop {
            tokio::select! {
                item = tcp.next() => {
                    let Some((stream, src, dst)) = item else {
                        break Err(anyhow::anyhow!("lwIP TCP listener closed"));
                    };
                    let dns = hijack.iter().any(|h| h.covers(true, dst));
                    if !admissible_on(dst, dns, local) || !ipv6::accept(local6, dst.ip(), dns) { continue; }
                    let engine = runtime.current();
                    tasks.spawn(async move {
                        let _ = crate::inbound::transparent(engine, stream, src, dst, dns).await;
                    });
                }
                item = datagrams.recv_from() => {
                    let (data, src, dst) = item?;
                    let dns = hijack.iter().any(|h| h.covers(false, dst));
                    if !admissible_on(dst, dns, local) || !ipv6::accept(local6, dst.ip(), dns) { continue; }
                    if dns {
                        let tx = sender.clone();
                        hijack_udp_dns(&runtime.current(), data, move |answer| {
                            let _ = tx.send_owned(answer, &dst, &src);
                        });
                    } else {
                        flows.send_with(src, smol_str::format_smolstr!("{}", dst.ip()), dst.port(), data,
                            || crate::udp::Reply::Tun(sender.clone(), dst));
                    }
                }
                event = changed.next(), if config.auto_route || config.inherited_fd.is_some() => {
                    event.context("route listener closed")??;
                    if config.ebbline || owned.is_some() {
                        let next = if let Some(routes) = &owned {
                        #[cfg(target_os="macos")]
                        if let Some(m) = &mut monitor { m.check_dns()?; }
                        if let Some(v6) = &owned6 { v6.verify()?; }
                        routes.changed_uplink()?
                        } else {routes::leased_uplink().ok()};
                        let Some(next) = next else {
                            // During a link drop keep the previous binding and
                            // await the next notification, never dial unbound.
                            // Remember the gap even if the same gateway returns.
                            link = None;
                            continue;
                        };
                        if link.as_ref() == Some(&next) {
                            continue;
                        }
                        let guard = meow_common::install_outbound_interface(&next.name)?;
                        guard.commit();
                        drop(binding.replace(guard));
                        link = Some(next);
                    }
                    // A leased utun already has its new global interface set by
                    // the controller. Both paths retire sockets on the old link.
                    let engine = runtime.current();
                    meow_dns::update_system_nameservers(None);
                    meow_dns::reset_pooled_connections();
                    engine.network_changed();
                    // Existing TCP tasks stay attached to their engine.
                    flows = crate::udp::Flows::new(runtime.clone()).with_udp_timeout(udp_timeout);
                }
                done = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(result) = done { result.context("TUN TCP task panicked")?; }
                }
            }
        }
    };
    tokio::select! {
        result = ingress => result,
        result = egress => result,
        result = dispatch => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hijacked_dns_answers_even_when_all_upstream_slots_are_busy() {
        let mut p: crate::engine::Profile = serde_json::from_value(serde_json::json!({
            "dns": {"enable":true,"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16",
                    "nameserver":["127.0.0.1:9"], "use-system-hosts":false},
            "rules":["MATCH,DIRECT"]
        }))
        .unwrap();
        let (engine, _) = crate::Engine::load(&mut p, std::path::Path::new("."), true)
            .await
            .unwrap();
        let _busy = engine
            .dns_limit
            .acquire_many(engine.dns_limit.available_permits() as u32)
            .await
            .unwrap();
        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03tun\x07example\0\0\x01\0\x01";
        let mut fake = None;
        for id in [1, 2] {
            let mut next = query.to_vec();
            next[1] = id;
            let (tx, mut rx) = oneshot::channel();
            hijack_udp_dns(&engine, next, move |bytes| tx.send(bytes).unwrap());
            let reply = rx
                .try_recv()
                .expect("local answer must already be enqueued");
            assert_eq!(reply[..2], [0x12, id]);
            assert_eq!(reply[6..8], [0, 1]);
            let ip = &reply[reply.len() - 4..];
            assert_eq!(ip[..2], [198, 18]);
            assert_eq!(fake.get_or_insert_with(|| ip.to_vec()).as_slice(), ip);
            hijack_udp_dns(&engine, reply, |_| panic!("responded to a DNS response"));
        }
        hijack_udp_dns(&engine, vec![0; 8], |_| {
            panic!("responded to a short packet")
        });
        assert_eq!(engine.dns_limit.available_permits(), 0);
    }

    #[test]
    fn no_tun_by_default_and_only_numbered_utun_names() {
        assert!(!Config::default().enable);
        assert!(device_name("utun1024"));
        for name in [
            "en0",
            "utun",
            "utun-1",
            "utun+3",
            "utun4294967295",
            "utun0 ",
        ] {
            assert!(!device_name(name));
        }
    }

    #[test]
    fn udp_timeout_is_seconds_and_checked_before_activation() {
        assert_eq!(Config::default().udp_timeout, 90);
        for seconds in [1, 17, 300, meow_common::MAX_DURATION_SECS] {
            let config: Config =
                serde_saphyr::from_str(&format!("udp-timeout: {seconds}\n")).unwrap();
            validate(&config).unwrap();
            assert_eq!(config.udp_timeout, seconds);
            let json = serde_json::to_value(&config).unwrap();
            assert_eq!(json["udp-timeout"], seconds);
            assert_eq!(serde_json::from_value::<Config>(json).unwrap(), config);
        }
        for seconds in [0, meow_common::MAX_DURATION_SECS + 1, u64::MAX] {
            let invalid = Config {
                udp_timeout: seconds,
                ..Config::default()
            };
            assert!(
                validate(&invalid)
                    .unwrap_err()
                    .to_string()
                    .contains("tun.udp-timeout")
            );
        }
        for value in ["-1", "0.5", "1s"] {
            assert!(serde_saphyr::from_str::<Config>(&format!("udp-timeout: {value}\n")).is_err());
        }
    }

    #[test]
    fn dns_hijack_respects_transport_address_and_port() {
        let dns = "192.0.2.53:53".parse().unwrap();
        let rule = Hijack::parse("udp://192.0.2.53:53").unwrap();
        assert!(rule.covers(false, dns));
        assert!(!rule.covers(true, dns));
        assert!(!rule.covers(false, "192.0.2.54:53".parse().unwrap()));
        assert!(!rule.covers(false, "192.0.2.53:5353".parse().unwrap()));
        let both = Hijack::parse("any:53").unwrap();
        assert!(both.covers(true, dns) && both.covers(false, dns));
        assert!(Hijack::parse("https://any:53").is_err());
        assert!(Hijack::parse("any:443").is_err());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn manual_routing_does_not_require_automatic_pool_coverage() {
        let mut config = Config {
            enable: true,
            route_address: vec!["192.0.2.0/24".into()],
            fake_pool: Some("198.18.0.0/16".parse().unwrap()),
            ..Config::default()
        };
        assert!(validate(&config).is_ok());
        config.auto_route = true;
        assert!(validate(&config).is_err());
        config.fake_pool = None;
        assert!(validate(&config).is_ok());
    }

    #[test]
    fn only_full_dns_hijack_can_publish_a_system_resolver() {
        let mut config = Config {
            enable: true,
            auto_route: true,
            fake_pool: Some("198.18.0.0/16".parse().unwrap()),
            ..Config::default()
        };
        let both = [Hijack::parse("any:53").unwrap()];
        let mut narrow = vec![Hijack::parse("udp://any:53").unwrap()];
        assert!(wants_system_dns(&config, &both));
        assert!(!wants_system_dns(&config, &narrow));
        narrow.push(Hijack::parse("tcp://192.0.2.1:53").unwrap());
        assert!(!wants_system_dns(&config, &narrow));
        narrow.push(Hijack::parse("tcp://any:53").unwrap());
        assert!(wants_system_dns(&config, &narrow));
        let encoded = serde_json::to_value(&config).unwrap();
        assert!(encoded.get("fake-pool").is_none());
        let mut decoded: Config = serde_json::from_value(encoded).unwrap();
        assert!(!wants_system_dns(&decoded, &both));
        decoded.fake_pool = config.fake_pool;
        assert_eq!(decoded, config);
        config.auto_route = false;
        assert!(!wants_system_dns(&config, &both));
    }

    #[test]
    fn control_peer_only_receives_hijacked_dns() {
        let peer = "198.18.0.2:53".parse().unwrap();
        let admissible = |dst, dns| admissible_on(dst, dns, DEFAULT_LOCAL);
        assert!(admissible(peer, true));
        assert!(!admissible(peer, false));
        assert!(!admissible("198.18.0.1:443".parse().unwrap(), false));
        assert!(admissible("198.18.0.4:443".parse().unwrap(), false));
        for dst in ["127.1.2.3:53", "[::1]:53", "224.0.0.1:53", "0.0.0.0:53"] {
            assert!(!admissible(dst.parse().unwrap(), true));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cancelled_reload_cannot_consume_the_lwip_barrier() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::select! {
            biased;
            _ = wait_previous(rx.clone()) => panic!("previous core still running"),
            _ = std::future::ready(()) => (),
        }
        tx.send(true).unwrap();
        drop(tx);
        wait_previous(rx).await.unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        drop(tx);
        assert!(wait_previous(rx).await.is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn custom_control_network_requires_manual_routes_and_a_distinct_peer() {
        let mut c = Config {
            enable: true,
            inet4_address: Some(vec!["192.0.2.1/30".parse().unwrap()]),
            ..Default::default()
        };
        validate(&c).unwrap();
        let local = c.endpoint().unwrap();
        assert!(!admissible_on(
            "192.0.2.2:80".parse().unwrap(),
            false,
            local
        ));
        assert!(admissible_on(
            "198.51.100.77:443".parse().unwrap(),
            false,
            local
        ));
        let mut copy: Config = serde_json::from_value(c.public_view()).unwrap();
        copy.normalize();
        assert_eq!(copy, c);
        c.auto_route = true;
        assert!(validate(&c).is_err());
        c.auto_route = false;
        for invalid in ["127.0.0.1/30", "1.1.1.1/30", "192.0.2.1/24", "192.0.2.2/30"] {
            c.inet4_address = Some(vec![invalid.parse().unwrap()]);
            assert!(validate(&c).is_err());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn controller_round_trip_preserves_utun_identity_and_rejects_custom_descriptors() {
        let before = Config {
            enable: true,
            auto_route: true,
            dns_hijack: vec!["any:53".into()],
            ..Default::default()
        };
        let mut view = before.public_view();
        assert_eq!(view["stack"], "Mixed");
        assert_eq!(view["file-descriptor"], 0);
        assert_eq!(view["inet4-address"], serde_json::json!(["198.18.0.1/30"]));
        let mut read: Config = serde_json::from_value(view.clone()).unwrap();
        read.normalize();
        validate(&read).unwrap();
        assert_eq!(before, read);
        for (key, value) in [
            ("file-descriptor", serde_json::json!(7)),
            ("file-descriptor", serde_json::json!(false)),
            ("inet4-address", serde_json::json!(["192.0.2.1/30"])),
            (
                "inet4-address",
                serde_json::json!(["198.18.0.1/30", "198.18.1.1/30"]),
            ),
            ("unknown", serde_json::json!("private-test")),
        ] {
            let mut bad = view.clone();
            bad[key] = value;
            let mut read: Config = serde_json::from_value(bad).unwrap();
            read.normalize();
            assert!(validate(&read).is_err());
            assert!(!read.public_view().to_string().contains("private-test"));
        }
        view["stack"] = "lwip".into();
        let explicit: Config = serde_json::from_value(view).unwrap();
        assert_eq!(explicit.public_view()["stack"], "lwip");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verge_shape_validates_offline() {
        let mut c: Config = serde_saphyr::from_str(
            "enable: true\nstack: mixed\nmtu: 1500\nauto-route: true\nauto-detect-interface: true\ndevice: utun1024\ndns-mode: ''\ndns-hijack: ['any:53']\nroute-exclude-address: [100.64.0.0/10]\n",
        ).unwrap();
        validate(&c).unwrap();
        c.auto_detect_interface = false;
        assert!(validate(&c).is_err());
    }
}
