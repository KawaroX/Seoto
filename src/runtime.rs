//! Publish one complete routing generation at a time. Accepted streams only
//! retain the chosen transport, never a retired graph for an idle tunnel.
use crate::{Engine, Options, control, engine::Profile, flows, inbound, proxies, tun, verge};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock, atomic::Ordering},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Mutex, mpsc, oneshot},
    task::JoinHandle,
};

const MAX: usize = 32 * 1024 * 1024;
fn read(path: &Path) -> Result<String> {
    #[cfg(windows)]
    let f = crate::win_fs::open_file(path).context("cannot open configuration")?;
    #[cfg(unix)]
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("cannot open configuration")?;
    ensure!(f.metadata()?.is_file(), "not a regular file");
    let mut s = String::new();
    f.take(MAX as u64 + 1).read_to_string(&mut s)?;
    ensure!(s.len() <= MAX, "configuration too large");
    Ok(s)
}
fn parse(text: &str) -> Result<Profile> {
    parse_for(text, false)
}
fn parse_for(text: &str, compat: bool) -> Result<Profile> {
    ensure!(
        !text.trim().is_empty() && text.len() <= MAX,
        "invalid profile size"
    );
    // YAML errors can contain raw credential-bearing source lines.
    let mut profile: Profile = serde_saphyr::from_str(text)
        .map_err(|_| anyhow::anyhow!("invalid profile YAML or field type"))?;
    let ipv6 = *profile.ipv6.get_or_insert(compat);
    if compat {
        // Match the reference release only for omitted settings. Never rewrite
        // explicit false, empty lists, configured agents or custom addresses.
        profile
            .global_ua
            .get_or_insert_with(|| "clash.meta/v1.19.36".into());
        if profile.tun.omitted[0] {
            profile.tun.auto_route = true;
        }
        if profile.tun.omitted[1] {
            profile.tun.dns_hijack = vec!["0.0.0.0:53".into()];
        }
        if profile.tun.omitted[2] {
            profile.tun.stack = "mips".into();
        }
    }
    profile.tun.omitted = [false; 3];
    profile.tun.file_addresses(ipv6);
    Ok(profile)
}
fn merge(target: &mut Value, patch: &Value) {
    if let (Some(base), Some(fields)) = (target.as_object_mut(), patch.as_object()) {
        for (k, v) in fields {
            merge(base.entry(k.clone()).or_insert(Value::Null), v)
        }
    } else {
        *target = patch.clone()
    }
}
fn apply(p: &mut Profile, changes: &Value) -> Result<()> {
    for (k, v) in changes.as_object().context("invalid patch")? {
        macro_rules! set {
            ($field:ident) => {
                p.$field = serde_json::from_value(v.clone())?
            };
        }
        match k.as_str() {
            "mode" => set!(mode),
            "mixed-port" => set!(mixed_port),
            "socks-port" => set!(socks_port),
            "ss-config" => set!(ss_config),
            "vmess-config" => set!(vmess_config),
            "tuic-server" => {
                p.tuic_server = serde_json::from_value(v.clone())
                    .map_err(|_| anyhow::anyhow!("invalid TUIC field type"))?
            }
            "inbound-tfo" => set!(inbound_tfo),
            "sniffing" => set!(sniffing),
            "geodata-mode" => set!(geodata_mode),
            "geodata-loader" => set!(geodata_loader),
            "geosite-matcher" => set!(geosite_matcher),
            "port" => set!(port),
            "allow-lan" => set!(allow_lan),
            "bind-address" => set!(bind_address),
            "interface-name" => set!(interface_name),
            "log-level" => set!(log_level),
            "ipv6" => set!(ipv6),
            "unified-delay" => set!(unified_delay),
            "tcp-concurrent" => set!(tcp_concurrent),
            "keep-alive-idle" => set!(keep_alive_idle),
            "keep-alive-interval" => set!(keep_alive_interval),
            "disable-keep-alive" => set!(disable_keep_alive),
            "global-ua" => set!(global_ua),
            "etag-support" => set!(etag_support),
            // Explicit [] is the way to clear a list. Reject null before a
            // merged patch can replace the previous credentials or ACL.
            "authentication" | "lan-allowed-ips" | "lan-disallowed-ips" | "skip-auth-prefixes"
                if v.is_null() =>
            {
                bail!("expected an access-control list")
            }
            "authentication" => {
                p.authentication = serde_json::from_value::<Vec<String>>(v.clone())
                    .map_err(|_| anyhow::anyhow!("invalid authentication list"))?
                    .into();
            }
            "lan-allowed-ips" => set!(lan_allowed_ips),
            "lan-disallowed-ips" => set!(lan_disallowed_ips),
            "skip-auth-prefixes" => set!(skip_auth_prefixes),
            "find-process-mode" => set!(find_process_mode),
            "listeners" => {
                p.listeners = serde_json::from_value(v.clone())
                    .map_err(|_| anyhow::anyhow!("invalid listener configuration"))?
            }
            "hosts" => set!(hosts),
            "sub-rules" => set!(sub_rules),
            "tun" | "dns" => {
                ensure!(v.is_object(), "expected map");
                let mut base = if k == "tun" {
                    serde_json::to_value(&p.tun)?
                } else {
                    serde_json::to_value(&p.dns)?
                };
                merge(&mut base, v);
                if k == "tun" {
                    p.tun = serde_json::from_value(base)?
                } else {
                    p.dns = serde_json::from_value(base)?
                }
            }
            "redir-port" | "tproxy-port" if v == 0 => {}
            _ => bail!("unsupported runtime field"),
        }
    }
    Ok(())
}
fn validate_interface(name: Option<&str>, opts: &Options) -> Result<()> {
    #[cfg(target_os = "macos")]
    if opts.tun_fd.is_some() {
        ensure!(
            name.is_some_and(|n| !n.is_empty()),
            "an inherited utun requires an outbound interface-name"
        );
    }
    if let Some(name) = name {
        #[cfg(windows)]
        if !name.is_empty() {
            ensure!(
                !name.contains('\0') && name.encode_utf16().count() <= 256,
                "invalid interface-name"
            );
            if !opts.offline {
                ensure!(
                    meow_common::outbound_iface::interface_index(name)?.is_some(),
                    "unknown interface-name"
                );
            }
        }
        #[cfg(unix)]
        ensure!(
            !name.contains('\0') && name.len() < libc::IFNAMSIZ,
            "invalid interface-name"
        );
        #[cfg(unix)]
        if !opts.offline && !name.is_empty() {
            let c = std::ffi::CString::new(name)?;
            // SAFETY: c is a valid NUL-terminated name for the duration of the call.
            ensure!(
                unsafe { libc::if_nametoindex(c.as_ptr()) } != 0,
                "unknown interface-name"
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn leased_interface_patch<'a>(delta: &'a Value, opts: &Options) -> Result<Option<&'a str>> {
    if opts.tun_fd.is_none()
        || !delta
            .as_object()
            .is_some_and(|m| m.len() == 1 && m.contains_key("interface-name"))
    {
        return Ok(None);
    }
    let name = delta["interface-name"]
        .as_str()
        .context("invalid interface-name")?
        .trim();
    validate_interface(Some(name), opts)?;
    Ok(Some(name))
}

fn configure(p: &mut Profile, opts: &Options) -> Result<()> {
    if opts.ebbline {
        p.profile.store_selected.get_or_insert(true);
        p.log_level = Some("debug".into());
    }
    p.tun.normalize();
    #[cfg(not(target_os = "macos"))]
    ensure!(
        p.inbound_mptcp != Some(true),
        "MPTCP listener unavailable on this platform"
    );
    if let Some(port) = opts.isolated {
        p.listeners.clear();
        p.ss_config = None;
        p.vmess_config = None;
        p.tuic_server = Default::default();
        p.profile.store_fake_ip = false;
        p.mixed_port = port;
        p.port = 0;
        p.socks_port = 0;
        p.allow_lan = false;
        p.tun.enable = false;
        p.external_controller = None;
        p.external_controller_unix = None;
        p.external_controller_pipe = None;
        p.dns.listen = None;
    }
    if let Some(port) = opts.dns_port {
        ensure!(p.dns.enable, "DNS is disabled");
        p.dns.listen = Some(([127, 0, 0, 1], port).into())
    }
    if !opts.offline {
        p.tun.enable &= opts.tun;
        p.allow_lan &= opts.lan;
    }
    #[cfg(target_os = "macos")]
    if let Some(fd) = opts.tun_fd {
        p.tun.inherit(fd)?;
    } else if opts.ebbline && p.tun.enable {
        ensure!(opts.offline || opts.ebbline_device, "missing Ebbline utun");
        p.tun.inherit(100)?;
        p.tun.ebbline = true;
        p.tun.device.clear();
        p.tun.route_exclude_address.clear();
        p.tun.extra.remove("inet6-route-exclude-address");
    }
    if opts.compat && p.tun.enable && matches!(p.tun.stack.as_str(), "mips" | "system" | "gvisor") {
        control::log("warning", || {
            "Seoto uses lwIP for this TUN stack request".into()
        });
        p.tun.stack = "lwip".into();
    }
    if let Some(name) = &mut p.interface_name {
        *name = name.trim().to_owned();
    }
    validate_interface(p.interface_name.as_deref(), opts)?;
    p.tun.fake_pool = p.dns.fake_pool()?;
    tun::validate(&p.tun)?;

    ensure!(
        !p.tun.enable || p.tun.dns_hijack.is_empty() || p.dns.enable,
        "DNS interception requires DNS"
    );
    if let Some(addr) = p.dns.listen {
        ensure!(
            addr.ip().is_loopback() || p.allow_lan,
            "LAN DNS requires LAN mode"
        );
    }
    ensure!(
        matches!(
            p.log_level.as_deref().unwrap_or("info"),
            "debug" | "info" | "warning" | "warn" | "error" | "silent"
        ),
        "invalid log-level"
    );
    Ok(())
}
fn settings(p: &Profile) -> Value {
    let authentication = (!p.authentication.is_empty()).then(|| {
        p.authentication
            .iter()
            .map(|entry| {
                entry
                    .split_once(':')
                    .map(|(name, _)| name)
                    .filter(|name| !crate::listeners::private_user(name))
                    .unwrap_or("<redacted>")
            })
            .collect::<Vec<_>>()
    });
    json!({"mixed-port":p.mixed_port,"port":p.port,"socks-port":p.socks_port,"redir-port":0,"tproxy-port":0,"allow-lan":p.allow_lan,
    "bind-address":p.bind_address.as_deref().unwrap_or("*"),"mode":p.mode.as_deref().unwrap_or("rule").to_ascii_lowercase(),
    "log-level":p.log_level.as_deref().unwrap_or("info"),"ipv6":p.ipv6.unwrap_or(false),"tun":p.tun.public_view(),"unified-delay":p.unified_delay,
    "tcp-concurrent":p.tcp_concurrent,"interface-name":p.interface_name.as_deref().unwrap_or(""),"routing-mark":0,"authentication":authentication,"find-process-mode":p.find_process_mode,
    "lan-allowed-ips":p.lan_allowed_ips.as_ref().map_or_else(||json!(["0.0.0.0/0","::/0"]),|nets|json!(nets)),
    "lan-disallowed-ips":p.lan_disallowed_ips,"skip-auth-prefixes":p.skip_auth_prefixes,
    "global-ua":p.global_ua.as_deref().unwrap_or("clash.meta/Seoto"),"etag-support":p.etag_support != Some(false),
    "keep-alive-idle":p.keep_alive_idle.unwrap_or(0),"keep-alive-interval":p.keep_alive_interval.unwrap_or(0),
    "disable-keep-alive":p.disable_keep_alive.unwrap_or(false),
    "inbound-tfo":p.inbound_tfo,"geodata-mode":p.geodata_mode,"geodata-loader":p.geodata_loader,
    "inbound-mptcp":p.inbound_mptcp.unwrap_or(false),
    "ss-config":p.ss_public.as_deref().unwrap_or(""),
    "vmess-config":p.vmess_public.as_deref().unwrap_or(""),
    "tuic-server":p.tuic_server.redacted(),
    "sniffing":p.sniffer.enable && p.sniffing.unwrap_or(true),
    "geosite-matcher":p.geosite_matcher,
    "geo-auto-update":p.geo_update.geo_auto_update,"geo-update-interval":p.geo_update.geo_update_interval,
    "geox-url":p.geo_update.geox_url,
    "dns":{"enable":p.dns.enable,"listen":p.dns.listen,"enhanced-mode":p.dns.mode().ok().map(|m|m.to_string())},
    "profile":{"store-selected":p.profile.store_selected.unwrap_or_default(),"store-fake-ip":p.profile.store_fake_ip}})
}
fn relieve() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut libc::c_void, goal: usize) -> usize;
        }
        // Release only unused pages left by the parser. No live cache is evicted.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}
struct State {
    engine: Arc<Engine>,
    settings: Value,
}
fn valid_pipe(path: &Path) -> bool {
    let Some(name) = path.to_str().and_then(|s| s.strip_prefix(r"\\.\pipe\")) else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 240
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}
type Endpoint = (Option<SocketAddr>, Option<PathBuf>, String);
fn controllers(o: &Options, p: &Profile) -> Result<Endpoint> {
    if o.isolated.is_some() {
        return Ok((None, None, String::new()));
    }
    let tcp = o
        .tcp
        .as_ref()
        .or(p.external_controller.as_ref())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<SocketAddr>())
        .transpose()?;
    let unix = o
        .unix
        .clone()
        .or_else(|| p.external_controller_unix.clone())
        .filter(|s| !s.as_os_str().is_empty());
    let secret = o.secret.clone().unwrap_or_else(|| p.secret.clone());
    if let Some(addr) = tcp {
        ensure!(
            addr.ip().is_loopback() && !secret.trim().is_empty(),
            "TCP controller requires loopback and secret"
        )
    }
    if let Some(path) = &unix {
        ensure!(path.is_absolute(), "absolute Unix controller path required")
    }
    let pipe = o
        .pipe
        .clone()
        .or_else(|| p.external_controller_pipe.clone())
        .filter(|p| !p.as_os_str().is_empty());
    if let Some(path) = &pipe {
        ensure!(
            cfg!(windows) && unix.is_none(),
            "named pipe requires Windows without a Unix controller"
        );
        ensure!(valid_pipe(path), "invalid local controller pipe name");
    }
    ensure!(
        cfg!(unix) || unix.is_none(),
        "Unix controller is unavailable"
    );
    Ok((tcp, pipe.or(unix), secret))
}
// An identical static profile may be submitted repeatedly by a GUI. Include
// geo databases in the identity, and always re-read dynamic providers.
#[derive(Default, PartialEq)]
struct Snapshot {
    profile: [u8; 32],
    files: [Option<(u64, u64, u64, i64, i64)>; 3],
}
impl Snapshot {
    fn new(root: &Path, text: &str) -> Self {
        use sha2::Digest;
        let files = ["Country.mmdb", "geosite.dat", "geoip.dat"].map(|name| {
            fs::metadata(root.join(name))
                .ok()
                .map(|m| crate::geo::file_identity(&m))
        });
        Self {
            profile: sha2::Sha256::digest(text.as_bytes()).into(),
            files,
        }
    }
}
struct AcceptLoop {
    socket: Arc<TcpListener>,
    task: JoinHandle<()>,
}

struct SsUdp {
    address: SocketAddr,
    listener: Arc<crate::listeners::Listener>,
    socket: Arc<UdpSocket>,
    task: JoinHandle<()>,
    lifetime: tokio::sync::watch::Sender<()>,
}

impl SsUdp {
    async fn retire(self) -> (SocketAddr, Arc<crate::listeners::Listener>) {
        // Stop new subscriptions, cancel in-flight dials and replies, then
        // wait for the last association to release the previous generation.
        // A replacement may be about to reuse the very same UDP socket.
        self.task.abort();
        let _ = self.task.await;
        self.lifetime.send_replace(());
        self.lifetime.closed().await;
        (self.address, self.listener)
    }
}

#[derive(Default)]
struct Driver {
    snapshot: Snapshot,
    // zstd::bulk allocates the worst-case output size. Only keep the
    // compressed bytes, without changing the snapshot used for hot reload.
    source: Box<[u8]>,
    patch: Value,
    ports: HashMap<SocketAddr, AcceptLoop>,
    ss_udp: Option<Box<SsUdp>>,
    tuic: Option<crate::tuic_server::Server>,
    inbound_tfo: bool,
    dns: Option<(
        SocketAddr,
        meow_dns::ResolverSlot,
        meow_dns::DnsServerShutdown,
        JoinHandle<()>,
    )>,
    draining_dns: Option<JoinHandle<()>>,
    tun: Option<(tun::Config, JoinHandle<()>)>,
    probes: Vec<JoinHandle<()>>,
    preparing: Option<Preparation>,
}

// A failed installation or cancelled startup must not detach a DNS task.
struct Preparation(JoinHandle<()>);
impl Drop for Preparation {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl Driver {
    fn stop_preparation(&mut self) {
        self.preparing = None;
    }
    fn prepare(&mut self, work: Option<futures::future::BoxFuture<'static, ()>>) {
        // No new work can also mean the same name is already being fetched.
        // Leave that single in-flight request available to foreground traffic.
        if let Some(work) = work {
            self.stop_preparation();
            self.preparing = Some(Preparation(tokio::spawn(work)));
        }
    }
    async fn stop_tun(&mut self) {
        if let Some((_config, task)) = self.tun.take() {
            #[cfg(windows)]
            let index = tun::active_index();
            task.abort();
            let _ = task.await;
            #[cfg(windows)]
            tun::wait_for_removal(&_config, index).await;
        }
    }
    async fn shutdown(&mut self) {
        self.stop_preparation();
        if let Some(server) = self.tuic.take() {
            server.retire().await;
        }
        if let Some(ss) = self.ss_udp.take() {
            ss.retire().await;
        }
        self.stop_tun().await;
        if let Some((_, _, stop, task)) = self.dns.take() {
            stop.stop();
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = self.draining_dns.take() {
            task.abort();
            let _ = task.await;
        }
        for (_, listener) in self.ports.drain() {
            listener.task.abort()
        }
        for task in self.probes.drain(..) {
            task.abort()
        }
    }
}
pub struct Runtime {
    pub(crate) secondary: Option<tokio::runtime::Handle>,
    state: RwLock<State>,
    driver: Mutex<Driver>,
    pub connections: Arc<flows::Table>,
    root: PathBuf,
    file: PathBuf,
    options: Options,
    controller: Endpoint,
    failed: mpsc::UnboundedSender<anyhow::Error>,
    #[cfg(target_os = "macos")]
    pub(crate) leased_uplink: tokio::sync::Notify,
    reschedule: tokio::sync::Notify,
    geo_reschedule: tokio::sync::Notify,
    geo_busy: Mutex<()>,
}
impl Runtime {
    pub fn current(&self) -> Arc<Engine> {
        self.state.read().unwrap().engine.clone()
    }
    pub(crate) fn ebbline(&self) -> bool {
        self.options.ebbline
    }
    pub fn configs(&self) -> Value {
        self.state.read().unwrap().settings.clone()
    }
    pub async fn select(&self, group: &str, member: Option<&str>) -> Result<()> {
        let mut driver = self.driver.lock().await;
        let e = self.current();
        let p = e.map.get(group).context("unknown proxy")?;
        let s = p.selection().context("not selectable")?;
        let previous = (!self.options.no_probes).then(|| e.default_leaf());
        let prev = s.fixed().or_else(|| p.current());
        if let Some(name) = member {
            s.set(name).await?
        } else {
            ensure!(s.can_unfix(), "manual group");
            s.force_set(None)
        }
        if self.configs()["profile"]["store-selected"] == true && self.options.isolated.is_none() {
            if let Err(err) = persist(&self.root, &e) {
                s.force_set(prev.as_deref().filter(|v| !v.is_empty()));
                return Err(err);
            }
        }
        if let Some(previous) = previous {
            driver.prepare(e.prepare_changed_default(previous));
        }
        Ok(())
    }
    fn spawn(&self, f: impl Future<Output = Result<()>> + Send + 'static) -> JoinHandle<()> {
        let tx = self.failed.clone();
        tokio::spawn(async move {
            if let Err(e) = f.await {
                let _ = tx.send(e);
            }
        })
    }
    async fn tunnel(
        self: &Arc<Self>,
        cfg: &tun::Config,
    ) -> Result<(JoinHandle<()>, oneshot::Sender<()>)> {
        let (tx, rx) = oneshot::channel();
        let runtime = self.clone();
        let cfg = cfg.clone();
        let fail = self.failed.clone();
        let (ack, armed) = oneshot::channel();
        let (enable, wait_for_publish) = oneshot::channel();
        let worker = self
            .secondary
            .clone()
            .unwrap_or_else(tokio::runtime::Handle::current);
        let task = worker.spawn(async move {
            let r = tun::run(cfg, runtime, tx, wait_for_publish).await;
            if armed.await.is_ok() {
                let _ = fail.send(
                    r.err()
                        .unwrap_or_else(|| anyhow::anyhow!("TUN stopped unexpectedly")),
                );
            }
        });
        let result = async {
            tokio::time::timeout(Duration::from_secs(15), rx).await???;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(err) = result {
            task.abort();
            let _ = task.await;
            return Err(err);
        }
        let _ = ack.send(());
        Ok((task, enable))
    }
    fn accept_loop(self: &Arc<Self>, socket: TcpListener, addr: SocketAddr) -> AcceptLoop {
        let socket = Arc::new(socket);
        let task = self.spawn(inbound::listen(socket.clone(), self.clone(), addr));
        AcceptLoop { socket, task }
    }

    fn ss_loop(
        self: &Arc<Self>,
        address: SocketAddr,
        listener: Arc<crate::listeners::Listener>,
        socket: Arc<UdpSocket>,
    ) -> Box<SsUdp> {
        let lifetime = tokio::sync::watch::channel(()).0;
        let task = self.spawn(crate::udp::ss_listen(
            self.clone(),
            address,
            listener.clone(),
            socket.clone(),
            lifetime.clone(),
        ));
        Box::new(SsUdp {
            address,
            listener,
            socket,
            task,
            lifetime,
        })
    }

    async fn install(
        self: &Arc<Self>,
        d: &mut Driver,
        e: Arc<Engine>,
        p: Profile,
        checks: Vec<proxies::Check>,
    ) -> Result<()> {
        let dns = p.dns.listen.filter(|_| p.dns.enable);
        let moving_dns = dns != d.dns.as_ref().map(|server| server.0);
        // At most one previous listener may drain. Before moving again,
        // join its bounded drain so an immediate A -> B -> A does not race
        // the old UDP socket. Ordinary updates never wait for slow answers.
        if (moving_dns || d.draining_dns.as_ref().is_some_and(JoinHandle::is_finished))
            && let Some(task) = d.draining_dns.take()
        {
            let _ = task.await;
        }
        let mut staged = HashMap::new();
        let tuic = crate::tuic_server::Update::stage(d.tuic.as_ref(), e.tuic.as_ref())?;
        let mut migrations = vec![];
        let mut guards = vec![];
        for &addr in e.listeners.keys() {
            let listener = if d.ports.contains_key(&addr) {
                None
            } else {
                match TcpListener::bind(addr).await {
                    Ok(listener) => Some(listener),
                    Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                        // A wildcard and an existing loopback binding of the same
                        // port can conflict. Defer this rebind until all unrelated
                        // validation is done, keeping established streams intact.
                        let conflicts = d
                            .ports
                            .keys()
                            .filter(|a| {
                                a.port() == addr.port()
                                    && !e.listeners.contains_key(a)
                                    && (addr.ip().is_unspecified() || a.ip().is_unspecified())
                            })
                            .copied()
                            .collect::<Vec<_>>();
                        if conflicts.is_empty() {
                            return Err(err.into());
                        }
                        migrations.push((conflicts, addr));
                        None
                    }
                    Err(err) => return Err(err.into()),
                }
            };
            guards.push(e.policy.register_local_tcp_listener(addr, false));
            staged.insert(addr, listener);
        }
        let _ = e.guards.set(guards);
        // Stage TCP and UDP together. Never advertise a partially bound SS
        // endpoint. A credential change can reuse the UDP socket, but the
        // old acceptor and its associations must retire before the new one.
        let ss = e.listeners.iter().find(|(_, l)| l.ss.is_some());
        let keep_ss = match (ss, d.ss_udp.as_deref()) {
            (Some((addr, listener)), Some(old)) => {
                *addr == old.address && *listener == old.listener
            }
            (None, None) => true,
            _ => false,
        };
        let mut new_ss = None;
        let mut migrate_ss = None;
        if let Some((&addr, listener)) = ss.filter(|_| !keep_ss) {
            let old = d.ss_udp.as_ref().map(|old| old.address);
            if let Some(old) = d.ss_udp.as_ref().filter(|old| old.address == addr) {
                new_ss = Some((addr, listener.clone(), old.socket.clone()));
            } else {
                match UdpSocket::bind(addr).await {
                    Ok(socket) => new_ss = Some((addr, listener.clone(), Arc::new(socket))),
                    Err(err)
                        if err.kind() == std::io::ErrorKind::AddrInUse
                            && old.is_some_and(|old| {
                                old.port() == addr.port()
                                    && (addr.ip().is_unspecified() || old.ip().is_unspecified())
                            }) =>
                    {
                        migrate_ss = Some((addr, listener.clone()));
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }
        ensure!(
            !staged.is_empty()
                || e.tuic.is_some()
                || dns.is_some()
                || p.tun.enable
                || self.controller.0.is_some()
                || self.controller.1.is_some(),
            "no listener configured"
        );
        let new_dns = if let Some(addr) = dns.filter(|_| moving_dns) {
            Some((
                addr,
                meow_dns::DnsServer::new(e.resolver.clone(), addr)
                    .bind()
                    .await?,
            ))
        } else {
            None
        };
        let next = settings(&p);
        let old_tun = d.tun.as_ref().map(|v| v.0.clone());
        let wanted = p.tun.enable.then_some(&p.tun);
        let changed = match (old_tun.as_ref(), wanted) {
            (Some(old), Some(new)) => !old.same_device(new),
            (None, None) => false,
            _ => true,
        };
        let mut displaced = vec![];
        let mut displaced_ss = None;
        let mut retuned = vec![];
        let mut stopped = false;
        let mut enable = None;
        let activate = async {
            for (conflicts, addr) in migrations {
                for old in conflicts {
                    if let Some(AcceptLoop { task, .. }) = d.ports.remove(&old) {
                        task.abort();
                        let _ = task.await;
                        displaced.push(old);
                    }
                }
                staged.insert(addr, Some(TcpListener::bind(addr).await?));
            }
            for (addr, entry) in &staged {
                if let Some(socket) = entry {
                    if p.inbound_tfo {
                        inbound::fast_open(socket, true)?;
                    }
                } else if p.inbound_tfo != d.inbound_tfo {
                    inbound::fast_open(&d.ports[addr].socket, p.inbound_tfo)?;
                    retuned.push(*addr);
                }
            }
            if let Some((addr, listener)) = migrate_ss {
                let old = d
                    .ss_udp
                    .take()
                    .context("missing SS listener during migration")?;
                displaced_ss = Some(old.retire().await);
                new_ss = Some((addr, listener, Arc::new(UdpSocket::bind(addr).await?)));
            }
            if changed {
                d.stop_tun().await;
                stopped = true;
            }
            if changed && let Some(cfg) = wanted {
                let (task, tx) = self.tunnel(cfg).await?;
                enable = Some(tx);
                d.tun = Some((cfg.clone(), task))
            }
            e.providers.commit()?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(err) = activate {
            drop(staged);
            drop(new_ss);
            if let Some((addr, listener)) = displaced_ss {
                match UdpSocket::bind(addr).await {
                    Ok(socket) => d.ss_udp = Some(self.ss_loop(addr, listener, Arc::new(socket))),
                    Err(failure) => {
                        let _ = self.failed.send(failure.into());
                    }
                }
            }
            for addr in retuned {
                if let Err(failure) = inbound::fast_open(&d.ports[&addr].socket, d.inbound_tfo) {
                    let _ = self.failed.send(failure.into());
                }
            }
            for old in displaced {
                match TcpListener::bind(old).await.and_then(|socket| {
                    if d.inbound_tfo {
                        inbound::fast_open(&socket, true)?;
                    }
                    Ok(socket)
                }) {
                    Ok(socket) => {
                        d.ports.insert(old, self.accept_loop(socket, old));
                    }
                    Err(failure) => {
                        let _ = self.failed.send(failure.into());
                    }
                }
            }
            if stopped {
                d.stop_tun().await;
                if let Some(old) = old_tun {
                    match self.tunnel(&old).await {
                        Ok((handle, tx)) => {
                            d.tun = Some((old, handle));
                            let _ = tx.send(());
                        }
                        Err(failure) => {
                            let _ = self.failed.send(failure);
                        }
                    }
                }
            }
            return Err(err);
        }
        if !keep_ss && let Some(old) = d.ss_udp.take() {
            old.retire().await;
        }
        control::set_log_level(p.log_level.as_deref().unwrap_or("info"));
        if let Some(cfg) = wanted {
            if cfg.strict_route && old_tun.as_ref().is_none_or(|old| !old.strict_route) {
                control::log("warning", || {
                    "tun.strict-route does not add filtering on macOS".into()
                });
            }
            if !changed && let Some((stored, _)) = &mut d.tun {
                stored.strict_route = cfg.strict_route;
                stored.processors_per_channel = cfg.processors_per_channel;
            }
        }
        #[cfg(target_os = "macos")]
        let switched = self.options.tun_fd.is_some()
            && self.state.read().unwrap().settings["interface-name"] != next["interface-name"];
        meow_common::set_global_interface_name(p.interface_name.as_deref());
        meow_common::dial::set_tcp_concurrent(p.tcp_concurrent);
        meow_common::set_global_ua(Some(p.global_ua.as_deref().unwrap_or("clash.meta/Seoto")));
        e.resolver.activate_fake_ip_persistence();
        // A rule-only refresh can arrive between selection and first use.
        // Preserve an unfinished preparation only while the same proxy and
        // bootstrap resolver remain active. Reload never starts a new query.
        if d.preparing.as_ref().is_some_and(|job| {
            changed || job.0.is_finished() || !e.shares_default_ech(&self.current())
        }) {
            d.stop_preparation();
        }
        e.publish();
        *self.state.write().unwrap() = State {
            engine: e.clone(),
            settings: next,
        };
        #[cfg(target_os = "macos")]
        if switched {
            self.leased_uplink.notify_one();
        }
        tuic.commit(&mut d.tuic, self).await;
        if let Some(tx) = enable {
            let _ = tx.send(());
        }
        d.inbound_tfo = p.inbound_tfo;
        if let Some((address, listener, socket)) = new_ss {
            d.ss_udp = Some(self.ss_loop(address, listener, socket));
        }
        d.ports.retain(|addr, listener| {
            if staged.contains_key(addr) {
                true
            } else {
                listener.task.abort();
                false
            }
        });
        for (addr, socket) in staged {
            if let Some(socket) = socket {
                d.ports.insert(addr, self.accept_loop(socket, addr));
                println!("proxy listening on {addr}");
            }
        }
        if moving_dns && let Some((_, _, stop, task)) = d.dns.take() {
            // Stop admitting requests, but retain the socket for UDP replies
            // and finish TCP frames already being answered. The DNS server
            // bounds both drains and closes idle TCP clients immediately.
            stop.stop();
            d.draining_dns = Some(task);
        }
        if let Some((addr, server)) = new_dns {
            println!("DNS listening on {addr}");
            d.dns = Some((
                addr,
                server.resolver_slot(),
                server.shutdown_handle(),
                self.spawn(async move { server.run().await.map_err(anyhow::Error::from_boxed) }),
            ));
        } else if let Some((_, slot, _, _)) = &d.dns {
            slot.write().resolver = e.resolver.clone();
        }
        for h in d.probes.drain(..) {
            h.abort()
        }
        if !self.options.no_probes {
            d.probes
                .extend(checks.into_iter().map(|c| tokio::spawn(c.run())));
            d.probes.extend(
                e.providers
                    .health_checks(&e.map)
                    .into_iter()
                    .map(tokio::spawn),
            );
        }
        self.reschedule.notify_one();
        self.geo_reschedule.notify_one();
        control::log("info", || "configuration applied".into());
        Ok(())
    }
    pub async fn patch(self: &Arc<Self>, mut delta: Value) -> Result<()> {
        // mihomo accepts these file-only fields in a PATCH but changes
        // them only when a whole configuration is loaded.
        if let Some(patch) = delta.as_object_mut() {
            for field in [
                "geo-auto-update",
                "geo-update-interval",
                "geox-url",
                "inbound-mptcp",
                "sniffer",
                "sniffer.enable",
            ] {
                patch.remove(field);
            }
        }
        // Canonicalize before merging with prior patches. Otherwise a legacy
        // name and its canonical spelling would become duplicate serde fields.
        if let Some(tun) = delta.get_mut("tun").and_then(Value::as_object_mut) {
            for name in ["route-address", "route-exclude-address"] {
                if let Some(value) = tun.remove(&format!("inet4-{name}")) {
                    ensure!(!tun.contains_key(name), "duplicate TUN route field");
                    tun.insert(name.to_owned(), value);
                }
            }
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut d = this.driver.lock().await;
            let mut changes = d.patch.clone();
            // Replacement maps must not retain removed hosts or old users.
            for name in ["hosts", "tuic-server"] {
                if delta.get(name).is_some()
                    && let Some(fields) = changes.as_object_mut()
                {
                    fields.remove(name);
                }
            }
            merge(&mut changes, &delta);
            // A leased utun follows the client's network notifications. Rebuilding
            // providers here could block recovery on a fetch via the old interface.
            #[cfg(target_os = "macos")]
            if let Some(name) = leased_interface_patch(&delta, &this.options)? {
                let mut live = this.state.write().unwrap();
                if live.settings["interface-name"] != name {
                    meow_common::set_global_interface_name(Some(name));
                    live.settings["interface-name"] = name.into();
                    this.leased_uplink.notify_one();
                }
                d.patch = changes;
                return Ok(());
            }
            // Changing only mode or verbosity must not disturb timers or reparse YAML.
            if delta.as_object().is_some_and(|o| {
                o.keys()
                    .all(|k| matches!(k.as_str(), "mode" | "log-level" | "sniffing"))
            }) {
                let mut tmp = Profile::default();
                apply(&mut tmp, &delta)?;
                let mode = tmp.mode.map(|m| m.to_ascii_lowercase());
                let code = match mode.as_deref() {
                    None => None,
                    Some("rule") => Some(0),
                    Some("global") => Some(1),
                    Some("direct") => Some(2),
                    _ => bail!("invalid mode"),
                };
                ensure!(
                    matches!(
                        tmp.log_level.as_deref(),
                        None | Some("debug" | "info" | "warning" | "warn" | "error" | "silent")
                    ),
                    "bad log-level"
                );
                ensure!(
                    delta
                        .as_object()
                        .unwrap()
                        .iter()
                        .all(|(k, v)| k == "sniffing" || v.is_string()),
                    "expected a string mode or log level"
                );
                let mut live = this.state.write().unwrap();
                if let Some(enabled) = tmp.sniffing {
                    let enabled = enabled && live.engine.sniffer.is_some();
                    live.engine.sniffing.store(enabled, Ordering::Relaxed);
                    live.settings["sniffing"] = enabled.into();
                }
                if let Some(n) = code {
                    let previous = (!this.options.no_probes).then(|| live.engine.default_leaf());
                    live.engine.mode.store(n, Ordering::Relaxed);
                    if let Some(previous) = previous {
                        d.prepare(live.engine.prepare_changed_default(previous));
                    }
                    live.settings["mode"] = json!(mode);
                }
                if let Some(l) = tmp.log_level {
                    control::set_log_level(&l);
                    live.settings["log-level"] = l.into();
                }
                d.patch = changes;
                return Ok(());
            }
            this.update(&mut d, None, changes, None, None).await
        })
        .await?
    }
    pub async fn disable_rules(self: &Arc<Self>, edits: HashMap<i64, Option<bool>>) -> Result<()> {
        let this = self.clone();
        tokio::spawn(async move {
            // Serialize with profile changes so an index always refers to
            // the exact generation we are about to rebuild.
            let mut d = this.driver.lock().await;
            let e = this.current();
            let mut state = e.rules.state.clone();
            for (index, disabled) in edits {
                let Ok(pos) = u32::try_from(index) else {
                    continue;
                };
                if pos as usize >= e.rules.len() {
                    continue;
                }
                if disabled.unwrap_or(false) {
                    state.disabled.insert(pos);
                } else {
                    state.disabled.remove(&pos);
                }
            }
            if state.disabled == e.rules.state.disabled {
                return Ok(());
            }
            drop(e);
            let patch = d.patch.clone();
            this.update(&mut d, None, patch, None, Some(state)).await
        })
        .await?
    }
    pub async fn reload(
        self: &Arc<Self>,
        path: Option<PathBuf>,
        payload: Option<String>,
        force: bool,
    ) -> Result<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut d = this.driver.lock().await;
            let text = match payload {
                Some(s) => s,
                None => {
                    let path = path.unwrap_or_else(|| this.file.clone());
                    let path = if path.is_absolute() {
                        path
                    } else {
                        this.root.join(path)
                    };
                    ensure!(
                        path == this.file
                            || (path.parent().is_some_and(|v| v == this.root)
                                && matches!(
                                    path.extension().and_then(|s| s.to_str()),
                                    Some("yaml" | "yml")
                                )),
                        "outside profile root"
                    );
                    read(&path)?
                }
            };
            if !force
                && d.patch.as_object().is_some_and(|m| m.is_empty())
                && {
                    // A certificate or CA can change at a stable path without
                    // changing the YAML or Geo snapshot. Re-stage only on
                    // explicit reload, without a background file watcher.
                    let active = this.current();
                    active.providers.is_empty()
                        && active.tuic.is_none()
                        && active.listeners.values().all(|l| l.tls.is_none())
                }
                && d.snapshot == Snapshot::new(&this.root, &text)
            {
                return Ok(());
            }
            this.update(&mut d, Some(text), json!({}), None, None).await
        })
        .await?
    }
    pub async fn refresh(self: &Arc<Self>, kind: &str, name: &str) -> Result<()> {
        let this = self.clone();
        let kind = kind.to_string();
        let name = name.to_string();
        tokio::spawn(async move {
            let mut d = this.driver.lock().await;
            ensure!(
                this.current().providers.contains(&kind, &name),
                "unknown provider"
            );
            let changes = d.patch.clone();
            this.update(&mut d, None, changes, Some((&kind, &name)), None)
                .await
        })
        .await?
    }
    async fn update(
        self: &Arc<Self>,
        d: &mut Driver,
        text: Option<String>,
        patch: Value,
        provider: Option<(&str, &str)>,
        switches: Option<crate::rules::RuleState>,
    ) -> Result<()> {
        let changed = text.is_some();
        let text = match text {
            Some(t) => t,
            None => String::from_utf8(zstd::bulk::decompress(&d.source, MAX)?)?,
        };
        let snapshot = Snapshot::new(&self.root, &text);
        let mut p = parse_for(&text, self.options.compat)?;
        apply(&mut p, &patch)?;
        configure(&mut p, &self.options)?;
        let source = if changed {
            Some(zstd::bulk::compress(text.as_bytes(), 1)?.into_boxed_slice())
        } else {
            None
        };
        drop(text);
        let old = self.current();
        let history = &old.rules.state;
        p.rule_state = if !changed || snapshot.profile == d.snapshot.profile {
            Some(switches.unwrap_or_else(|| history.clone()))
        } else if history.has_history() {
            let previous = String::from_utf8(zstd::bulk::decompress(&d.source, MAX)?)?;
            Some(history.remap(&parse(&previous)?.rules, &p.rules))
        } else {
            None
        };
        let _binding = if p.tun.enable
            && p.tun.auto_route
            && d.tun.as_ref().is_none_or(|v| !v.0.same_device(&p.tun))
        {
            tun::prepare(&p.tun)?
        } else {
            None
        };
        let (e, checks) = Engine::stage(&mut p, &self.root, false, Some(&old), provider).await?;
        restore(&e, choices(&old)).await;
        self.install(d, e, p, checks).await?;
        if let Some(source) = source {
            d.source = source
        }
        d.snapshot = snapshot;
        d.patch = patch;
        old.resolver
            .retire_replaced_fake_ip(Some(&self.current().resolver));
        drop(old);
        relieve();
        Ok(())
    }
    pub async fn refresh_geo(self: &Arc<Self>) -> Result<()> {
        ensure!(
            self.options.isolated.is_none(),
            "isolated profile is read-only"
        );
        let this = self.clone();
        // Abandoning the HTTP request cannot cancel a live installation.
        tokio::spawn(async move { this.update_geo(true).await }).await?
    }

    async fn update_geo(self: &Arc<Self>, force: bool) -> Result<()> {
        let _busy = self.geo_busy.try_lock().context("Geo update in progress")?;
        let engine = self.current();
        // Route the downloads through this exact generation. Keep the live
        // controller available during network I/O, including profile changes.
        let staged = engine.geo_update.stage(&self.root, &engine, force).await?;
        if staged.is_empty() {
            return Ok(());
        }
        let mut d = self.driver.lock().await;
        ensure!(
            Arc::ptr_eq(&engine, &self.current()),
            "profile changed during Geo update"
        );
        drop(engine);
        let patch = d.patch.clone();
        let transaction = staged.install()?;
        // Existing mmaps stay valid. A missing category or a failed DNS
        // rebuild rolls all files back before another reload gets the lock.
        self.update(&mut d, None, patch, None, None).await?;
        transaction.commit();
        Ok(())
    }

    async fn geo_updates(self: Arc<Self>) {
        if self.options.isolated.is_some() {
            return;
        }
        loop {
            let Some(wait) = self.current().geo_update.next(&self.root) else {
                self.geo_reschedule.notified().await;
                continue;
            };
            if !wait.is_zero() {
                tokio::select! {
                    _ = self.geo_reschedule.notified() => continue,
                    _ = tokio::time::sleep(wait) => {}
                }
            }
            if self.update_geo(false).await.is_err() {
                control::log("warning", || {
                    "Geo update failed, retaining active databases".into()
                });
                tokio::select! {
                    _ = self.geo_reschedule.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {},
                }
            }
        }
    }

    async fn providers(self: Arc<Self>) {
        loop {
            let Some(wait) = self.current().providers.next_refresh() else {
                self.reschedule.notified().await;
                continue;
            };
            tokio::select! {
                _=self.reschedule.notified()=>continue,
                _=tokio::time::sleep(wait.max(Duration::from_secs(1)))=>{}
            }
            let mut d = self.driver.lock().await;
            let patch = d.patch.clone();
            if self.update(&mut d, None, patch, None, None).await.is_err() {
                drop(d);
                control::log("warning", || {
                    "provider refresh failed, keeping previous configuration".into()
                });
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
    }
}
type Choices = HashMap<String, String>;
fn choices(e: &Engine) -> Choices {
    e.map
        .iter()
        .filter_map(|(name, p)| {
            let sel = p.selection()?;
            let now = sel.fixed().or_else(|| p.current())?;
            (!now.is_empty()).then(|| (name.to_string(), now))
        })
        .collect()
}
async fn restore(e: &Engine, choices: Choices) {
    for (name, now) in choices {
        if let Some(sel) = e.map.get(name.as_str()).and_then(|p| p.selection()) {
            let _ = sel.set(&now).await;
        }
    }
}
fn persist(root: &Path, e: &Engine) -> Result<()> {
    let temp = root.join(format!(".seoto-selected-{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let mut f = options.write(true).create_new(true).open(&temp)?;
    let result = (|| {
        f.write_all(&serde_json::to_vec(&choices(e))?)?;
        fs::rename(&temp, root.join(".seoto-selected.json"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub async fn run(opts: Options, secondary: Option<tokio::runtime::Handle>) -> Result<()> {
    let path = opts
        .file
        .clone()
        .unwrap_or_else(|| PathBuf::from("config.yaml"));
    let file = if path.is_absolute() {
        path
    } else if let Some(dir) = &opts.root {
        dir.join(path)
    } else {
        path
    };
    let file = std::path::absolute(file)?;
    let root = std::path::absolute(
        opts.root
            .clone()
            .unwrap_or_else(|| file.parent().unwrap().to_owned()),
    )?;
    meow_common::set_home_dir(root.clone());
    let text = read(&file)?;
    let mut p = parse_for(&text, opts.compat)?;
    let (nodes, groups) = (p.proxies.len(), p.proxy_groups.len());
    configure(&mut p, &opts)?;
    let controller = controllers(&opts, &p)?;
    if !opts.offline {
        meow_common::set_global_interface_name(p.interface_name.as_deref());
    }
    let binding = if opts.offline {
        None
    } else {
        tun::prepare(&p.tun)?
    };
    let (engine, checks) = Engine::stage(&mut p, &root, opts.offline, None, None).await?;
    println!(
        "{} nodes, {} groups, {} rules, DNS {} ({})",
        nodes,
        groups,
        engine.rules.len(),
        if p.dns.enable { "enabled" } else { "disabled" },
        engine.resolver.mode()
    );
    if opts.offline {
        return Ok(());
    }
    if p.profile.store_selected.unwrap_or_default()
        && opts.isolated.is_none()
        && let Some(saved) = read(&root.join(".seoto-selected.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    {
        restore(&engine, saved).await;
    }
    if opts.verge || (opts.compat && root.join("profiles.yaml").is_file()) {
        verge::restore(&root, &engine).await
    }
    // The outbound interface guard is already installed and the effective
    // selection is final. Only a dedicated numeric DoH pool can run before
    // publish() installs the global resolver. Never await it for readiness.
    let preparation = if opts.no_probes {
        None
    } else {
        engine
            .startup_ech()
            .map(|work| Preparation(tokio::spawn(work)))
    };
    let snapshot = Snapshot::new(&root, &text);
    let source = zstd::bulk::compress(text.as_bytes(), 1)?.into_boxed_slice();
    drop(text);
    let (failed, mut errors) = mpsc::unbounded_channel();
    let runtime = Arc::new(Runtime {
        secondary,
        connections: engine.connections.clone(),
        root,
        file,
        options: opts,
        state: RwLock::new(State {
            engine: engine.clone(),
            settings: settings(&p),
        }),
        controller: controller.clone(),
        driver: Mutex::new(Driver {
            snapshot,
            source,
            patch: json!({}),
            ..Default::default()
        }),
        failed,
        #[cfg(target_os = "macos")]
        leased_uplink: Default::default(),
        reschedule: Default::default(),
        geo_reschedule: Default::default(),
        geo_busy: Mutex::new(()),
    });
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    #[cfg(windows)]
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    #[cfg(windows)]
    let mut term = tokio::signal::windows::ctrl_break()?;
    {
        let mut d = runtime.driver.lock().await;
        runtime.install(&mut d, engine, p, checks).await?;
        // Only startup and explicit selector/mode changes can prepare ECH.
        // Provider refreshes and reloads never poll DNS for an idle node.
        if preparation.is_some() {
            d.preparing = preparation;
        } else if !runtime.options.no_probes {
            d.prepare(runtime.current().prepare_changed_default(None));
        }
    }
    drop(binding);
    relieve();
    let providers = tokio::spawn(runtime.clone().providers());
    let geo_updates = tokio::spawn(runtime.clone().geo_updates());
    let server = async {
        if controller.0.is_none() && controller.1.is_none() {
            std::future::pending::<()>().await;
        }
        control::serve(runtime.clone(), controller.0, controller.1, controller.2).await
    };
    tokio::pin!(server);
    let result = loop {
        #[cfg(unix)]
        let reload = hup.recv();
        #[cfg(windows)]
        let reload = std::future::pending::<()>();
        tokio::select! {
            _=term.recv()=>break Ok(()),
            _=interrupt.recv()=>break Ok(()),
            _=reload=>{let app=runtime.clone();tokio::spawn(async move{if app.reload(None,None,false).await.is_err(){control::log("error",||"SIGHUP reload failed".into());}});},
            Some(e)=errors.recv()=>break Err(e),
            r=&mut server=>break r,
        }
    };
    providers.abort();
    geo_updates.abort();
    let _ = geo_updates.await;
    runtime.driver.lock().await.shutdown().await;
    runtime.current().resolver.shutdown_fake_ip()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ebbline_requires_paired_paths_and_preserves_explicit_persistence() {
        let mut opts = Options {
            file: Some("/tmp/client/core/run.yaml".into()),
            root: Some("/tmp/client/core".into()),
            unix: Some("/tmp/client/core.sock".into()),
            ..Default::default()
        };
        assert!(opts.is_ebbline());
        opts.unix = Some("/tmp/other/core.sock".into());
        assert!(!opts.is_ebbline());
        opts.offline = true;
        opts.file = Some("/tmp/client/core/check.yaml".into());
        assert!(opts.is_ebbline());
        opts.ebbline = true;
        for (text, expected) in [
            ("rules: []", true),
            ("profile: {store-selected: false}", false),
        ] {
            let mut p = parse_for(text, true).unwrap();
            configure(&mut p, &opts).unwrap();
            assert_eq!(p.profile.store_selected, Some(expected));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ebbline_tun_requires_a_verified_inherited_device() {
        let mut opts = Options {
            ebbline: true,
            tun: true,
            compat: true,
            ..Default::default()
        };
        let load = |opts: &Options, fd: i32| {
            let mut p = parse_for(
                &format!(
                    "dns: {{enable: true}}\ntun: {{enable: true, file-descriptor: {fd}, auto-route: false}}"
                ),
                true,
            )?;
            configure(&mut p, opts)?;
            Ok::<_, anyhow::Error>(p)
        };
        assert!(load(&opts, 100).is_err());
        opts.offline = true;
        assert!(load(&opts, 99).is_err());
        let p = load(&opts, 100).unwrap();
        assert!(p.tun.ebbline && !p.tun.auto_route);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn leased_utun_requires_matching_launch_authority_on_every_load() {
        let config = "interface-name: en0\ndns: {enable: true}\ntun: {enable: true, file-descriptor: 100, auto-route: false}";
        let mut opts = Options {
            compat: true,
            offline: true,
            ..Default::default()
        };
        let load = |opts: &Options, delta| {
            let mut p = parse_for(config, true)?;
            apply(&mut p, &delta)?;
            configure(&mut p, opts)?;
            Ok::<_, anyhow::Error>(p)
        };
        assert!(load(&opts, json!({})).is_err());
        opts.tun_fd = Some(100);
        let p = load(&opts, json!({})).unwrap();
        let view = settings(&p);
        assert_eq!(view["tun"]["file-descriptor"], 100);
        let same = load(&opts, json!({"tun": view["tun"]})).unwrap();
        assert!(same.tun.same_device(&p.tun));
        for patch in [
            json!({"tun":{"file-descriptor":101}}),
            json!({"tun":{"auto-route":true}}),
            json!({"tun":{"enable":false}}),
            json!({"interface-name":""}),
        ] {
            assert!(load(&opts, patch).is_err());
        }
        use std::os::fd::AsRawFd;
        let (s, _) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(tun::check_inherited(s.as_raw_fd()).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_valid_single_interface_patches_can_skip_reloading_a_leased_tunnel() {
        let mut opts = Options::default();
        let delta = json!({"interface-name":" lo0 "});
        assert_eq!(leased_interface_patch(&delta, &opts).unwrap(), None);
        opts.tun_fd = Some(100);
        assert_eq!(leased_interface_patch(&delta, &opts).unwrap(), Some("lo0"));
        for bad in [json!("  "), json!("en\0"), json!(null), json!(false)] {
            assert!(leased_interface_patch(&json!({"interface-name":bad}), &opts).is_err());
        }
        let mixed = json!({"interface-name":"lo0", "tun":{"enable":false}});
        assert_eq!(leased_interface_patch(&mixed, &opts).unwrap(), None);
    }

    #[test]
    fn controller_pipe_stays_local() {
        assert!(valid_pipe(Path::new(
            r"\\.\pipe\verge-mihomo-sidecar-release-012345"
        )));
        for bad in [
            r"\\remote\pipe\service",
            r"\\.\pipe\",
            r"\\.\pipe\a\b",
            r"\\.\pipe\b/../x",
            "localhost",
        ] {
            assert!(!valid_pipe(Path::new(bad)));
        }
    }

    #[test]
    fn compatibility_defaults_preserve_explicit_values() {
        for text in ["mode: rule", "tun: {enable: false}"] {
            let profile = parse_for(text, true).unwrap();
            assert_eq!(profile.ipv6, Some(true));
            assert_eq!(profile.tun.stack, "mips");
            assert!(profile.tun.auto_route);
            assert_eq!(profile.tun.dns_hijack, ["0.0.0.0:53"]);
        }
        let p = parse_for("ipv6: false\nglobal-ua: custom\ntun: {auto-route: false, stack: mixed, dns-hijack: []}", true).unwrap();
        assert_eq!(p.ipv6, Some(false));
        assert_eq!(p.global_ua.as_deref(), Some("custom"));
        assert!(!p.tun.auto_route && p.tun.dns_hijack.is_empty());
        assert_eq!(p.tun.stack, "mixed");
    }

    #[test]
    fn file_ipv6_and_disabled_tun_patches_keep_address_semantics() {
        let mut p = parse("ipv6: true\ntun: {enable: false}").unwrap();
        assert_eq!(
            settings(&p)["tun"]["inet6-address"],
            json!(["fdfe:dcba:9876::1/126"])
        );
        let v6 = json!({"tun":{"inet6-address":["fd12:3456::1/126"]}});
        apply(&mut p, &v6).unwrap();
        assert_eq!(
            settings(&p)["tun"]["inet6-address"],
            v6["tun"]["inet6-address"]
        );
        apply(&mut p, &json!({"tun":{"inet6-address":[]}})).unwrap();
        p.tun.normalize();
        assert!(settings(&p)["tun"].get("inet6-address").is_none());

        let mut p = parse("ipv6: false\ntun: {inet6-address: ['fd12:3456::1/126']}").unwrap();
        assert!(settings(&p)["tun"].get("inet6-address").is_none());
        apply(&mut p, &v6).unwrap();
        assert_eq!(
            settings(&p)["tun"]["inet6-address"],
            v6["tun"]["inet6-address"]
        );
        p.tun.enable = true;
        tun::validate(&p.tun).unwrap();
        assert!(parse("tun: {inet6-address: ['127.0.0.1/8']}").is_err());
    }

    #[test]
    fn darwin_tun_metadata_patch_keeps_the_same_device_and_io_options() {
        let mut p = parse("tun: {enable: true, stack: mixed}").unwrap();
        let default = p.tun.clone();
        assert_eq!(settings(&p)["tun"]["processors-per-channel"], 1);
        assert_eq!(settings(&p)["tun"]["recvmsgx"], true);
        apply(
            &mut p,
            &json!({"tun":{"processors-per-channel":3,"strict-route":true}}),
        )
        .unwrap();
        assert!(default.same_device(&p.tun));
        assert_eq!(settings(&p)["tun"]["strict-route"], true);
        apply(&mut p, &json!({"tun":{"recvmsgx":false}})).unwrap();
        assert!(!default.same_device(&p.tun));
        let view = settings(&p)["tun"].clone();
        assert!(view.get("recvmsgx").is_none());
        let before = p.tun.clone();
        apply(&mut p, &json!({"tun":view})).unwrap();
        p.tun.normalize();
        assert_eq!(before, p.tun);
        assert!(apply(&mut p, &json!({"tun":{"processors-per-channel":-1}})).is_err());
        assert!(apply(&mut p, &json!({"tun":{"recvmsgx":"yes"}})).is_err());
    }

    #[test]
    fn controller_access_lists_distinguish_missing_empty_and_populated() {
        let mut p = parse("mixed-port: 8002").unwrap();
        let empty = settings(&p);
        for key in ["authentication", "lan-disallowed-ips", "skip-auth-prefixes"] {
            assert_eq!(empty.get(key), Some(&Value::Null));
        }
        let lists = json!({"authentication":[],"lan-disallowed-ips":[],"skip-auth-prefixes":[]});
        apply(&mut p, &lists).unwrap();
        let patched = settings(&p);
        let json_profile: Profile = serde_json::from_value(lists).unwrap();
        for view in [patched, settings(&json_profile)] {
            assert!(view["authentication"].is_null());
            assert_eq!(view["lan-disallowed-ips"], json!([]));
            assert_eq!(view["skip-auth-prefixes"], json!([]));
        }
        let mut p = parse(
            "mixed-port: 8002\nallow-lan: true\n\
             authentication: ['Alice:secret:more', '10000000-0000-4000-8000-000000000001:hidden']\n\
             lan-disallowed-ips: ['192.0.2.0/24']\nskip-auth-prefixes: ['2001:db8::/32']",
        )
        .unwrap();
        let bindings = crate::listeners::compile(&mut p, &proxies::Map::new()).unwrap();
        let listener = bindings.values().next().unwrap();
        assert!(Arc::ptr_eq(&p.authentication, &listener.auth));
        assert!(listener.requires_auth("127.0.0.1".parse().unwrap()));
        assert!(!listener.requires_auth("2001:db8::1".parse().unwrap()));
        assert!(!listener.permits("192.0.2.1".parse().unwrap()));
        let view = settings(&p);
        assert_eq!(view["lan-disallowed-ips"], json!(["192.0.2.0/24"]));
        assert_eq!(view["skip-auth-prefixes"], json!(["2001:db8::/32"]));
        assert_eq!(view["authentication"], json!(["Alice", "<redacted>"]));
        let encoded = view.to_string();
        for private in ["secret:more", "10000000-0000", "hidden"] {
            assert!(!encoded.contains(private));
        }
    }

    #[test]
    fn null_cannot_silently_clear_credentials_or_access_lists() {
        let mut p = parse("mixed-port: 8002").unwrap();
        apply(&mut p, &json!({"authentication":["Bob:pass:word"]})).unwrap();
        for key in ["authentication", "lan-disallowed-ips", "skip-auth-prefixes"] {
            for null in ["null", "~", ""] {
                assert!(parse(&format!("{key}: {null}\n")).is_err());
            }
            let fields = json!({(key):null});
            assert!(serde_json::from_value::<Profile>(fields.clone()).is_err());
            assert!(apply(&mut p, &fields).is_err());
        }
        assert!(apply(&mut p, &json!({"lan-allowed-ips":null})).is_err());
        let bindings = crate::listeners::compile(&mut p, &proxies::Map::new()).unwrap();
        let listener = bindings.values().next().unwrap();
        assert!(listener.requires_auth("127.0.0.1".parse().unwrap()));
        assert_eq!(settings(&p)["authentication"], json!(["Bob"]));
        apply(&mut p, &json!({"authentication":[]})).unwrap();
        assert!(settings(&p)["authentication"].is_null());
    }

    #[test]
    fn isolation_never_exposes_an_encrypted_listener() {
        let mut p = parse(
            "allow-lan: true\nss-config: 'ss://aes-256-gcm:test@:8001'\n\
             vmess-config: 'vmess://:00000000-0000-4000-8000-000000000001@:8003'\n\
             tuic-server: {enable: true, listen: ':8004', private-key: secret}\n",
        )
        .unwrap();
        assert!(p.tuic_server.enable);
        let opts = Options {
            isolated: Some(8002),
            ..Default::default()
        };
        configure(&mut p, &opts).unwrap();
        let bindings = crate::listeners::compile(&mut p, &proxies::Map::new()).unwrap();
        assert_eq!(bindings.len(), 1);
        assert!(bindings.contains_key(&"127.0.0.1:8002".parse().unwrap()));
        assert!(p.ss_config.is_none());
        assert_eq!(settings(&p)["ss-config"], "");
        assert!(p.vmess_config.is_none());
        assert_eq!(settings(&p)["vmess-config"], "");
        assert!(!p.tuic_server.enable);
        assert_eq!(settings(&p)["tuic-server"]["enable"], false);
        assert!(p.tuic_server.parse(false).unwrap().is_none());
    }
}
