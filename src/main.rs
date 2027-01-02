mod control;
mod dns;
mod engine;
mod flows;
mod geo;
#[cfg(all(target_os = "macos", feature = "heap-audit"))]
mod heap_audit;
mod inbound;
mod installer;
mod listeners;
mod outbound;
mod providers;
mod proxies;
mod relay;
mod rules;
mod runtime;
mod sniff;
mod ss_server;
mod tuic_server;
mod tun;
mod udp;
mod verge;
#[cfg(windows)]
mod win_fs;

use anyhow::{Context, Result, bail, ensure};
use engine::Engine;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

static VERBOSE: AtomicBool = AtomicBool::new(false);
fn diagnose(error: &anyhow::Error) {
    control::log("debug", || "flow ended with an error".into());
    if VERBOSE.load(Ordering::Relaxed) {
        let category = if let Some(e) = error.downcast_ref::<std::io::Error>() {
            format!("I/O ({:?})", e.kind())
        } else if error.is::<tokio::time::error::Elapsed>() {
            "timeout".into()
        } else if let Some(e) = error.downcast_ref::<meow_common::MeowError>() {
            outbound_failure(e).into()
        } else {
            "request rejected or closed".into()
        };
        eprintln!("flow ended: {category}");
    }
}
// Match known failure stages for diagnostics. Never print server errors,
// URLs, endpoint addresses, credentials or user-supplied names.
fn outbound_failure(e: &meow_common::MeowError) -> &'static str {
    use meow_common::MeowError::*;
    let message = e.to_string().to_ascii_lowercase();
    for (pattern, label) in [
        ("ech configuration unavailable", "ech-lookup"),
        ("connection refused", "connection-refused"),
        ("quic handshake timed out", "quic-timeout"),
        ("quic handshake failed", "quic-handshake"),
        ("endpoint closed", "quic-peer-closed"),
        ("ech", "ech-handshake"),
        ("certificate", "tls-certificate"),
        ("xhttp", "xhttp-stream"),
        ("http/3", "http3-stream"),
        ("vless", "vless-setup"),
    ] {
        if message.contains(pattern) {
            return label;
        }
    }
    match e {
        Dns(_) => "dns",
        Io(err) => match err.kind() {
            std::io::ErrorKind::TimedOut => "io-timeout",
            std::io::ErrorKind::ConnectionReset => "io-reset",
            std::io::ErrorKind::UnexpectedEof => "io-eof",
            std::io::ErrorKind::NetworkUnreachable => "network-unreachable",
            _ => "io-other",
        },
        Proxy(_) => "protocol",
        _ => "outbound",
    }
}
#[derive(Default)]
struct Options {
    file: Option<PathBuf>,
    root: Option<PathBuf>,
    offline: bool,
    isolated: Option<u16>,
    dns_port: Option<u16>,
    verge: bool,
    compat: bool,
    ebbline: bool,
    #[cfg(target_os = "macos")]
    ebbline_device: bool,
    no_probes: bool,
    lan: bool,
    tun: bool,
    #[cfg(target_os = "macos")]
    tun_fd: Option<i32>,
    unix: Option<PathBuf>,
    pipe: Option<PathBuf>,
    tcp: Option<String>,
    secret: Option<String>,
    workers: Option<usize>,
}
impl Options {
    // Ebbline renames imported binaries. Match its paired config and private
    // controller arguments, never a field from an untrusted subscription.
    fn is_ebbline(&self) -> bool {
        let (Some(root), Some(file)) = (&self.root, &self.file) else {
            return false;
        };
        if self.isolated.is_some() || !root.ends_with("core") || !root.is_absolute() {
            return false;
        }
        if self.offline {
            return file == &root.join("check.yaml");
        }
        file == &root.join("run.yaml")
            && (self.unix.as_ref() == Some(&root.with_file_name("core.sock"))
                || self
                    .pipe
                    .as_ref()
                    .is_some_and(|p| p.to_string_lossy().starts_with(r"\\.\pipe\ebbline-")))
    }
}

fn args() -> Result<Option<Options>> {
    let mut opt = Options::default();
    opt.compat = std::env::args_os()
        .next()
        .as_deref()
        .and_then(|arg| std::path::Path::new(arg).file_name())
        .is_some_and(|name| {
            matches!(
                name.to_str(),
                Some(
                    "mihomo"
                        | "verge-mihomo"
                        | "verge-mihomo-alpha"
                        | "mihomo.exe"
                        | "verge-mihomo.exe"
                        | "verge-mihomo-alpha.exe"
                )
            )
        });
    let mut args = std::env::args().skip(1);
    while let Some(key) = args.next() {
        let (key, mut inline) = match key.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (key.as_str(), None),
        };
        let mut val = || {
            inline
                .take()
                .or_else(|| args.next())
                .context("argument requires a value")
        };
        match key {
            "--mihomo-compat" | "--compatibility" => opt.compat = true,
            "-f" | "--config" => opt.file = Some(val()?.into()),
            "-d" => opt.root = Some(val()?.into()),
            "-t" | "--test" => opt.offline = true,
            "--verge" => opt.verge = true,
            "--no-probes" => opt.no_probes = true,
            "--isolated" => opt.isolated = Some(val()?.parse()?),
            "--dns-port" => opt.dns_port = Some(val()?.parse()?),
            "--allow-lan" => opt.lan = true,
            "--tun" => opt.tun = true,
            #[cfg(target_os = "macos")]
            "--tun-fd" => {
                let fd = val()?.parse()?;
                ensure!(
                    fd >= 3 && opt.tun_fd.is_none(),
                    "invalid inherited utun descriptor"
                );
                opt.tun_fd = Some(fd);
                opt.tun = true;
            }
            "--workers" => opt.workers = Some(val()?.parse()?),
            "-ext-ctl-unix" | "--ext-ctl-unix" | "--external-controller-unix" => {
                opt.unix = Some(val()?.into())
            }
            "-ext-ctl-pipe" | "--ext-ctl-pipe" | "--external-controller-pipe" => {
                opt.pipe = Some(val()?.into())
            }
            "-ext-ctl" | "--ext-ctl" => opt.tcp = Some(val()?),
            "-secret" | "--secret" => opt.secret = Some(val()?),
            "--verbose" => VERBOSE.store(true, Ordering::Relaxed),
            "-v" | "--version" => {
                if key == "-v" {
                    println!("Mihomo compatible Seoto-{}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                println!("seoto {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-h" | "--help" => {
                println!(
                    "seoto [-t] (-f PATH | --verge) [-d GEO_DIRECTORY] [--isolated MIXED_PORT]
           [--dns-port PORT] [--workers N] [--mihomo-compat] [--allow-lan] [--tun] [-ext-ctl-unix PATH | -ext-ctl-pipe NAME]
seoto verge <install|restore|check> [--service] [--dir ABSOLUTE_PATH]
-t validates the profile offline. --verge reads the local generated profile and
runs isolated on 127.0.0.1:17890 by default. Isolation turns off LAN, TUN and
profile controllers. --dns-port adds a loopback DNS listener. --no-probes
disables scheduled checks for isolated test runs. --mihomo-compat honors the
profile LAN and TUN settings and enables Verge controller conventions."
                );
                #[cfg(target_os = "macos")]
                println!(
                    "--tun-fd FD accepts a matching tun.file-descriptor for a client-managed utun with auto-route disabled."
                );
                return Ok(None);
            }
            _ => bail!("unknown argument, see --help"),
        }
    }
    if opt.verge {
        ensure!(opt.file.is_none(), "use either --verge or -f");
        #[cfg(target_os = "macos")]
        let data = PathBuf::from(std::env::var_os("HOME").context("missing HOME")?)
            .join("Library/Application Support");
        #[cfg(windows)]
        let data = PathBuf::from(std::env::var_os("APPDATA").context("missing APPDATA")?);
        #[cfg(all(unix, not(target_os = "macos")))]
        let data = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|v| v.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".local/share")))
            .context("missing XDG_DATA_HOME or HOME")?;
        opt.file = Some(data.join("io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"));
        opt.isolated.get_or_insert(17890);
    }
    opt.ebbline = opt.is_ebbline();
    opt.compat |= opt.ebbline;
    if opt.compat && opt.isolated.is_none() {
        opt.lan = true;
        opt.tun = true;
    }
    ensure!(
        opt.isolated != Some(0) && opt.dns_port != Some(0),
        "port out of range"
    );
    ensure!(
        opt.isolated.is_none() || (!opt.tun && !opt.lan),
        "isolation conflicts with LAN or TUN"
    );
    Ok(Some(opt))
}

fn main() -> Result<()> {
    let mut command = std::env::args_os().skip(1);
    if command.next().as_deref() == Some(std::ffi::OsStr::new("verge")) {
        return installer::run(command);
    }
    drop(command);
    #[allow(unused_mut)]
    let Some(mut opts) = args()? else {
        return Ok(());
    };
    #[cfg(unix)]
    if opts.ebbline && !opts.offline {
        // The GUI uses sigwait, so the child inherits a blocked SIGTERM.
        unsafe {
            let mut set = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::sigaddset(&mut set, sig);
            }
            ensure!(
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) == 0,
                "cannot unblock shutdown signals"
            );
        }
    }
    let workers = opts.workers.unwrap_or(2);
    ensure!((1..=64).contains(&workers), "workers must be 1..64");
    #[cfg(target_os = "macos")]
    if !opts.offline {
        if workers <= 2 {
            limit_malloc_magazines();
        }
        // After the allocator re-exec, before creating any workers or sockets.
        if let Some(fd) = opts.tun_fd {
            tun::check_inherited(fd)?;
        } else if opts.ebbline {
            opts.ebbline_device = tun::check_inherited(100).is_ok();
        }
    }
    // Keep the TUN device, lwIP and the flows they spawn on one reactor.
    // The other reactor owns listeners, DNS and the control plane. A task
    // running on one thread never needs the other to poll its TCP socket.
    if workers == 2 && !opts.offline {
        return run_pair(opts);
    }
    let mut rt = if workers == 1 || opts.offline {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(workers);
        builder
    };
    rt.enable_all()
        .build()?
        .block_on(Box::pin(runtime::run(opts, None)))
}

/// With at most two reactors, keep two sets of allocator free lists instead
/// of spreading reusable blocks across CPUs as macOS migrates the threads.
/// Avoid aggressive page decommit on the TLS transfer path. libmalloc reads
/// the setting at process startup, before main. Re-enter once, before opening
/// sockets, spawning threads, loading credentials or taking TUN routes.
#[cfg(target_os = "macos")]
fn limit_malloc_magazines() {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    const KEY: &str = "MallocMaxMagazines";
    const ATTEMPTED: &str = "SEOTO_MALLOC_INITIALIZED";
    if [KEY, ATTEMPTED, "MallocSpaceEfficient"]
        .iter()
        .any(|key| std::env::var_os(key).is_some())
    {
        return;
    }
    // Never follow a caller-supplied executable name, PATH, or an untrusted
    // path when running as a service. Keep the existing process if the OS
    // does not allow re-exec (e.g. the executable was removed).
    let Ok(exe) = std::env::current_exe().and_then(std::fs::canonicalize) else {
        return;
    };
    // SAFETY: these identity queries have no arguments or side effects.
    let (uid, euid, gid, egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    if uid != euid || gid != egid {
        return;
    }
    if euid == 0 {
        for path in exe.ancestors() {
            let Ok(meta) = path.symlink_metadata() else {
                return;
            };
            // In a sticky temporary directory the next component must
            // itself be root-owned, as checked on the previous iteration.
            let sticky_dir = meta.is_dir() && meta.mode() & 0o1000 != 0;
            if meta.uid() != 0 || meta.is_symlink() || (meta.mode() & 0o022 != 0 && !sticky_dir) {
                return;
            }
        }
    }
    let mut args = std::env::args_os();
    let mut command = std::process::Command::new(exe);
    if let Some(name) = args.next() {
        command.arg0(name);
    }
    let _ = command.args(args).env(KEY, "2").env(ATTEMPTED, "1").exec();
}

fn run_pair(opts: Options) -> Result<()> {
    let reactor = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    };
    let main = reactor()?;
    let io = reactor()?;
    let secondary = io.handle().clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = std::thread::Builder::new()
        .name("seoto-io".into())
        .spawn(move || {
            let _ = io.block_on(stopped);
        })?;
    let result = main.block_on(Box::pin(runtime::run(opts, Some(secondary))));
    // runtime::run first waits for any active TUN cleanup. Drop both
    // reactors outside an asynchronous context, including on startup error.
    drop(stop);
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("I/O worker terminated"))?;
    result
}
