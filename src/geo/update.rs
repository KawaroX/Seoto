//! Update only the databases used by the published engine. Downloads never
//! overwrite a mapped file: validate staged inodes, swap them, then commit
//! only after the caller has activated the new routing and DNS generation.
use super::Fields;
use crate::engine::Engine;
use anyhow::{Context, Result, anyhow, bail, ensure};
use hyper::{Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use meow_common::{ConnType, metadata_ip_literal};
use meow_transport::{
    Stream, Transport,
    tls::{TlsConfig, TlsLayer},
};
use reqwest::Url;
use serde::{Deserialize, Serialize, Serializer};
use std::{
    borrow::Cow,
    ffi::{CStr, CString},
    fs::{File, Metadata, OpenOptions},
    hash::{BuildHasher, RandomState},
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use tokio::io::{AsyncWriteExt, BufWriter};

#[cfg(unix)]
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt},
    io::{AsRawFd, FromRawFd},
};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::{Pending, directory, existing};

const HOUR: Duration = Duration::from_secs(3600);
const LIMIT: u64 = 128 << 20;
const TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Config {
    pub geo_auto_update: bool,
    pub geo_update_interval: u64,
    pub geox_url: Urls,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            geo_auto_update: false,
            geo_update_interval: 24,
            geox_url: Urls::default(),
        }
    }
}

// YAML spelling differs from the controller's JSON spelling.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct Urls {
    #[serde(
        rename(serialize = "geo-ip"),
        alias = "geo-ip",
        serialize_with = "display_url"
    )]
    pub geoip: Cow<'static, str>,
    #[serde(
        rename(serialize = "geo-site"),
        alias = "geo-site",
        serialize_with = "display_url"
    )]
    pub geosite: Cow<'static, str>,
    #[serde(serialize_with = "display_url")]
    pub mmdb: Cow<'static, str>,
    #[serde(serialize_with = "display_url")]
    pub asn: Cow<'static, str>,
}

fn display_url<S: Serializer>(raw: &str, serializer: S) -> Result<S::Ok, S::Error> {
    let shown = match Url::parse(raw) {
        Ok(url) if url.username().is_empty() && url.password().is_none() => {
            raw.split(['?', '#']).next().unwrap_or_default()
        }
        _ => "",
    };
    serializer.serialize_str(shown)
}

impl Default for Urls {
    fn default() -> Self {
        macro_rules! official {
            ($file:literal) => {
                Cow::Borrowed(concat!(
                    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/",
                    $file
                ))
            };
        }
        Self {
            geoip: official!("geoip.dat"),
            geosite: official!("geosite.dat"),
            mmdb: official!("geoip.metadb"),
            asn: official!("GeoLite2-ASN.mmdb"),
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Ip,
    Mmdb,
    Site,
}

impl Kind {
    fn file(self) -> &'static CStr {
        match self {
            Self::Ip => c"geoip.dat",
            Self::Mmdb => c"Country.mmdb",
            Self::Site => c"geosite.dat",
        }
    }
}

#[derive(Clone)]
pub(crate) struct Plan {
    sources: Vec<(Kind, Cow<'static, str>)>,
    auto: Option<Arc<Schedule>>,
}

struct Schedule {
    interval: Duration,
    retry_after: Mutex<Option<Instant>>,
}

impl Config {
    pub(crate) fn plan(&self, dat: bool, use_ip: bool, use_site: bool) -> Result<Plan> {
        let mut sources = Vec::new();
        if use_ip {
            sources.push(if dat {
                (Kind::Ip, self.geox_url.geoip.clone())
            } else {
                (Kind::Mmdb, self.geox_url.mmdb.clone())
            });
        }
        if use_site {
            sources.push((Kind::Site, self.geox_url.geosite.clone()));
        }
        // No ASN reader is registered. Even an explicit URL does not opt an
        // unused database into downloading or create a background timer.
        let auto = if self.geo_auto_update && !sources.is_empty() {
            ensure!(
                (1..=24 * 366 * 10).contains(&self.geo_update_interval),
                "invalid geo-update-interval in hours"
            );
            for (_, source) in &sources {
                parse_url(source)?;
            }
            Some(Arc::new(Schedule {
                interval: Duration::from_secs(self.geo_update_interval * 3600),
                retry_after: Mutex::new(None),
            }))
        } else {
            None
        };
        Ok(Plan { sources, auto })
    }
}

impl Plan {
    pub(crate) fn next(&self, root: &Path) -> Option<Duration> {
        let schedule = self.auto.as_ref()?;
        let now = Instant::now();
        if let Some(deadline) = *schedule.retry_after.lock().unwrap()
            && deadline > now
        {
            return Some(deadline - now);
        }
        let dir = match directory(root) {
            Ok(dir) => dir,
            Err(_) => return Some(HOUR),
        };
        let now = SystemTime::now();
        let mut earliest = schedule.interval;
        for (kind, _) in &self.sources {
            let Ok(modified) = existing(&dir, kind.file()).and_then(|m| Ok(m.modified()?)) else {
                return Some(HOUR);
            };
            let elapsed = now.duration_since(modified).unwrap_or_default();
            earliest = earliest.min(schedule.interval.saturating_sub(elapsed));
        }
        Some(earliest)
    }

    pub(crate) async fn stage(&self, root: &Path, engine: &Engine, force: bool) -> Result<Staged> {
        let mut staged = Staged(Vec::new());
        if self.sources.is_empty() || (!force && self.next(root) != Some(Duration::ZERO)) {
            return Ok(staged);
        }
        // Shared by all clones, including cancelled downloads and reloads
        // that fail after installation. An explicit controller retry is free
        // to bypass the cooldown. A new generation computes actual file age.
        if let Some(auto) = &self.auto {
            *auto.retry_after.lock().unwrap() = Some(Instant::now() + HOUR);
        }
        let dir = Arc::new(directory(root)?);
        for (kind, source) in &self.sources {
            let url = parse_url(source)?;
            let old = existing(&dir, kind.file())?;
            let (item, file) = Pending::new(dir.clone(), *kind, &old)?;
            staged.0.push(item);
            let mut out = BufWriter::with_capacity(64 << 10, tokio::fs::File::from_std(file));
            tokio::time::timeout(TIMEOUT, download(engine, url, &mut out))
                .await
                .context("Geo database download timed out")??;
            out.flush().await?;
            let file = out.into_inner().into_std().await;
            let kind = *kind;
            let stamp = tokio::task::spawn_blocking(move || {
                file.sync_all()?;
                let meta = file.metadata()?;
                ensure!(
                    (1..=LIMIT).contains(&meta.len()),
                    "invalid Geo database size"
                );
                // SAFETY: only the private, completed staging descriptor is
                // mapped here. It is never written after the buffered flush.
                let map = unsafe { memmap2::Mmap::map(&file)? };
                validate(kind, &map).map_err(|_| anyhow!("invalid Geo database"))?;
                Ok::<_, anyhow::Error>(stamp(&meta))
            })
            .await??;
            staged.0.last_mut().unwrap().new = Some(stamp);
        }
        Ok(staged)
    }
}

fn parse_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow!("invalid geox-url"))?;
    check_url(&url)?;
    Ok(url)
}

fn check_url(url: &Url) -> Result<bool> {
    let host = url.host_str().context("missing Geo download host")?;
    let ip = metadata_ip_literal(host).map(|ip| ip.to_canonical());
    let local = ip.is_some_and(|ip| ip.is_loopback());
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.port_or_known_default().is_some_and(|p| p != 0)
            && (url.scheme() == "https" || (url.scheme() == "http" && local)),
        "Geo download requires HTTPS or literal loopback HTTP"
    );
    ensure!(
        !host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
            && !ip.is_some_and(|ip| !local
                && (ip.is_unspecified() || ip.is_multicast() || crate::rules::local_ip(ip))),
        "unsafe Geo download host"
    );
    Ok(local)
}

async fn connect(engine: &Engine, url: &Url) -> Result<Box<dyn Stream>> {
    let host = url.host_str().context("missing Geo download host")?;
    let port = url
        .port_or_known_default()
        .context("missing Geo download port")?;
    let local = check_url(url)?;
    // Respect the active policy on every redirect (including REJECT). Use
    // the core's own egress so TUN binding, proxy DNS and TLS stay consistent.
    let (proxy, mut meta, _) = engine
        .route(([0; 4], 0).into(), host, port, ConnType::Inner, false, None)
        .await
        .map_err(|_| anyhow!("Geo download rejected by policy"))?;
    // DIRECT exempts internal flows. Re-enable its per-address private-IP
    // checks for external origins, including after a DNS redirect/rebind.
    meta.conn_type = ConnType::Http;
    meta.src_ip = None;
    meta.internal = local;
    meta.disallow_private = !local;
    let stream: Box<dyn Stream> = Box::new(
        proxy
            .dial_tcp(&meta)
            .await
            .map_err(|_| anyhow!("Geo download connection failed"))?,
    );
    if url.scheme() == "http" {
        return Ok(stream);
    }
    let mut tls = TlsConfig::new(host.trim_start_matches('[').trim_end_matches(']'));
    tls.alpn = vec!["http/1.1".into()];
    TlsLayer::with_system_roots(&tls)
        .map_err(|_| anyhow!("invalid Geo TLS configuration"))?
        .connect(stream)
        .await
        .map_err(|_| anyhow!("Geo TLS handshake failed"))
}

async fn download(
    engine: &Engine,
    mut url: Url,
    out: &mut BufWriter<tokio::fs::File>,
) -> Result<()> {
    for _ in 0..=5 {
        let local = check_url(&url)?;
        let stream = connect(engine, &url).await?;
        let (mut tx, connection) = http1::Builder::new()
            .max_buf_size(64 << 10)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| anyhow!("Geo HTTP handshake failed"))?;
        let mut target = url.path().to_owned();
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        let request = Request::get(target)
            .header(header::HOST, url.authority())
            .header(header::USER_AGENT, "clash.meta/Seoto")
            .header(header::CONNECTION, "close")
            .body(axum::body::Body::empty())
            .map_err(|_| anyhow!("invalid Geo request"))?;
        let step = {
            let read = async {
                let reply = tx
                    .send_request(request)
                    .await
                    .map_err(|_| anyhow!("Geo HTTP request failed"))?;
                let mut response: reqwest::Response = reply.map(reqwest::Body::wrap).into();
                if response.status().is_redirection() {
                    let next = response
                        .headers()
                        .get(header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| url.join(s).ok())
                        .context("invalid Geo redirect")?;
                    ensure!(
                        local == check_url(&next)? && (!local || url.origin() == next.origin()),
                        "unsafe Geo redirect"
                    );
                    return Ok::<_, anyhow::Error>(Some(next));
                }
                ensure!(response.status() == 200, "unexpected Geo download status");
                ensure!(
                    response.content_length().unwrap_or(0) <= LIMIT,
                    "oversized Geo response"
                );
                let mut size = 0u64;
                while let Some(chunk) = response
                    .chunk()
                    .await
                    .map_err(|_| anyhow!("Geo response interrupted"))?
                {
                    size += chunk.len() as u64;
                    ensure!(size <= LIMIT, "oversized Geo response");
                    out.write_all(&chunk).await?;
                }
                Ok(None)
            };
            tokio::pin!(read);
            tokio::select! {
                result = &mut read => result,
                _ = connection => read.await,
            }?
        };
        let Some(next) = step else {
            return Ok(());
        };
        url = next;
    }
    bail!("too many Geo redirects")
}

// Check the full envelope, including trailing groups the lazy runtime reader
// may never visit. The subsequent engine reload additionally compiles every
// selected list and rejects removed categories or invalid selected patterns.
fn validate(kind: Kind, bytes: &[u8]) -> Result<()> {
    if matches!(kind, Kind::Mmdb) {
        let db = maxminddb::Reader::from_source(bytes)?;
        ensure!(
            !db.metadata()
                .database_type
                .to_ascii_uppercase()
                .contains("ASN"),
            "expected country data"
        );
        db.verify()?;
        return Ok(());
    }
    let mut groups = Fields(bytes);
    let mut any = false;
    while let Some((tag, blob, _)) = groups.next()? {
        ensure!(tag >= 8, "invalid database tag");
        if tag != 10 {
            continue;
        }
        let mut group = Fields(blob);
        let mut name = None;
        while let Some((tag, data, _)) = group.next()? {
            match tag {
                10 => name = Some(std::str::from_utf8(data)?),
                18 => {
                    let mut row = Fields(data);
                    let (mut ip, mut prefix, mut text, mut code) = (0, 0, &[][..], 0);
                    while let Some((key, bytes, n)) = row.next()? {
                        match key {
                            8 => code = n,
                            10 => ip = bytes.len(),
                            16 => prefix = n,
                            18 => text = bytes,
                            _ => ensure!(key >= 8, "invalid row tag"),
                        }
                    }
                    match kind {
                        Kind::Ip => ensure!(
                            (ip == 4 && prefix <= 32) || (ip == 16 && prefix <= 128),
                            "invalid GeoIP prefix"
                        ),
                        Kind::Site => ensure!(
                            code <= 3 && !std::str::from_utf8(text)?.is_empty(),
                            "invalid GeoSite value"
                        ),
                        Kind::Mmdb => unreachable!(),
                    }
                    any = true;
                }
                _ => ensure!(tag >= 8, "invalid group tag"),
            }
        }
        ensure!(name.is_some_and(|s| !s.is_empty()), "missing category");
    }
    ensure!(any, "empty Geo database");
    Ok(())
}

#[cfg(unix)]
fn directory(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?)
}

#[cfg(unix)]
fn open(dir: &File, name: &CStr, flags: i32) -> Result<File> {
    // SAFETY: all names are single components, the parent descriptor stays
    // live, and a successful openat returns a fresh owning descriptor.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn existing(dir: &File, name: &CStr) -> Result<Metadata> {
    let m = open(dir, name, libc::O_RDONLY)?.metadata()?;
    ensure!(m.is_file(), "Geo database must be a regular file");
    Ok(m)
}

fn stamp(m: &Metadata) -> super::FileIdentity {
    super::file_identity(m)
}

#[cfg(unix)]
fn swap(dir: &File, a: &CStr, b: &CStr) -> io::Result<()> {
    let fd = dir.as_raw_fd();
    // SAFETY: both live C strings are single names under the open directory.
    // Exchange keeps a rollback inode without ever removing the reader's path.
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renameatx_np(fd, a.as_ptr(), fd, b.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            a.as_ptr(),
            fd,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let rc = -1;
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
struct Pending {
    dir: Arc<File>,
    dest: &'static CStr,
    temp: CString,
    old: super::FileIdentity,
    created: (u64, u64),
    new: Option<super::FileIdentity>,
    swapped: bool,
    committed: bool,
}

#[cfg(unix)]
impl Pending {
    fn new(dir: Arc<File>, kind: Kind, old: &Metadata) -> Result<(Self, File)> {
        let temp = CString::new(format!(
            ".seoto-geo-{:016x}.tmp",
            RandomState::new().hash_one(kind.file())
        ))?;
        let file = open(&dir, &temp, libc::O_CREAT | libc::O_EXCL | libc::O_RDWR)?;
        let m = file.metadata()?;
        Ok((
            Self {
                dir,
                dest: kind.file(),
                temp,
                old: stamp(old),
                created: (m.dev(), m.ino()),
                new: None,
                swapped: false,
                committed: false,
            },
            file,
        ))
    }

    fn identity(&self, name: &CStr) -> Option<super::FileIdentity> {
        existing(&self.dir, name).ok().map(|m| stamp(&m))
    }

    fn install(&mut self) -> Result<()> {
        let previous = existing(&self.dir, self.dest)?;
        let candidate = open(&self.dir, &self.temp, libc::O_RDONLY)?;
        ensure!(
            stamp(&previous) == self.old && Some(stamp(&candidate.metadata()?)) == self.new,
            "Geo database changed during download"
        );
        swap(&self.dir, self.dest, &self.temp)?;
        self.swapped = true;
        ensure!(
            self.identity(self.dest) == self.new && self.identity(&self.temp) == Some(self.old),
            "Geo database changed during installation"
        );
        // The service can run as root on behalf of a desktop user. Keep the
        // original reader set and owner without copying execute, special,
        // group-write or world-write bits. Never chmod/chown a pathname.
        let fd = candidate.as_raw_fd();
        let mode = ((previous.mode() & 0o644) | 0o400) as libc::mode_t;
        // SAFETY: fd is the checked regular file descriptor held over the
        // exchange. Rights are applied before publication of the new engine.
        unsafe {
            if libc::geteuid() == 0 && libc::fchown(fd, previous.uid(), previous.gid()) != 0 {
                return Err(io::Error::last_os_error().into());
            }
            if libc::fchmod(fd, mode) != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for Pending {
    fn drop(&mut self) {
        if self.swapped && !self.committed {
            if self.identity(self.dest) != self.new
                || self.identity(&self.temp) != Some(self.old)
                || swap(&self.dir, self.dest, &self.temp).is_err()
            {
                // Never erase an externally replaced file or the last backup.
                eprintln!("Geo database rollback conflict; previous inode retained");
                return;
            }
        }
        let expected = if self.committed {
            (self.old.0, self.old.1)
        } else {
            self.created
        };
        if self
            .identity(&self.temp)
            .is_some_and(|m| (m.0, m.1) == expected)
        {
            // SAFETY: unlinkat removes only this directory entry, never a target
            // behind a symlink. No recursive operations or arbitrary paths.
            unsafe {
                libc::unlinkat(self.dir.as_raw_fd(), self.temp.as_ptr(), 0);
            }
        }
    }
}

pub(crate) struct Staged(Vec<Pending>);

impl Staged {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn install(mut self) -> Result<Transaction> {
        for entry in &mut self.0 {
            entry.install()?;
        }
        Ok(Transaction(self.0))
    }
}

#[must_use = "commit only after successfully publishing the replacement engine"]
pub(crate) struct Transaction(Vec<Pending>);

impl Transaction {
    pub(crate) fn commit(mut self) {
        for entry in &mut self.0 {
            entry.committed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_names_overrides_and_redaction() {
        #[derive(Deserialize)]
        struct Profile {
            #[serde(flatten)]
            geo: Config,
        }
        let p: Profile = serde_saphyr::from_str(
            "geo-auto-update: true\ngeo-update-interval: 6\ngeox-url:\n  geoip: http://127.0.0.1:1234/file?token=private\n  geosite: https://user:pw@example.org/sites",
        ).unwrap();
        assert!(p.geo.geo_auto_update);
        assert_eq!(p.geo.geo_update_interval, 6);
        let out = serde_json::to_value(&p.geo).unwrap();
        assert_eq!(out["geox-url"]["geo-ip"], "http://127.0.0.1:1234/file");
        assert_eq!(out["geox-url"]["geo-site"], "");
        assert!(
            out["geox-url"]["mmdb"]
                .as_str()
                .unwrap()
                .ends_with("/latest/geoip.metadb")
        );
        assert!(p.geo.plan(true, true, false).is_ok());
        assert!(p.geo.plan(true, false, true).is_err());
        let default = Config::default();
        assert_eq!(default.geo_update_interval, 24);
        assert!(!default.geo_auto_update);
    }

    #[test]
    fn schedule_requires_opt_in_and_an_active_reader() {
        let mut config = Config::default();
        let unused = Path::new("not-a-database-directory");
        assert!(
            config
                .plan(true, true, true)
                .unwrap()
                .next(unused)
                .is_none()
        );
        config.geo_auto_update = true;
        assert!(
            config
                .plan(true, false, false)
                .unwrap()
                .next(unused)
                .is_none()
        );
        let plan = config.plan(false, true, false).unwrap();
        assert_eq!(plan.sources.len(), 1);
        assert!(matches!(plan.sources[0].0, Kind::Mmdb));
        config.geo_update_interval = 0;
        assert!(config.plan(false, true, false).is_err());
        config.geo_update_interval = u64::MAX;
        assert!(config.plan(true, false, true).is_err());
    }

    #[test]
    fn unsafe_origins_and_corrupt_databases_are_rejected() {
        for raw in [
            "file:///dev/null",
            "http://example.org/data",
            "https://user:pw@host/data",
            "https://169.254.169.254/data",
            "https://[::ffff:10.0.0.1]/data",
            "https://localhost/data",
            "https://host/data#fragment",
        ] {
            assert!(parse_url(raw).is_err());
        }
        assert!(parse_url("http://127.0.0.1:8080/data").is_ok());
        let ip = b"\x0a\x0e\x0a\x02ZZ\x12\x08\x0a\x04\xc0\0\x02\0\x10\x18";
        let site = b"\x0a\x0b\x0a\x02ZZ\x12\x05\x08\x03\x12\x01x";
        assert!(validate(Kind::Ip, ip).is_ok());
        assert!(validate(Kind::Site, site).is_ok());
        assert!(validate(Kind::Mmdb, ip).is_err());
        assert!(validate(Kind::Ip, site).is_err());
        assert!(validate(Kind::Site, ip).is_err());
        let mut bytes = ip.to_vec();
        bytes.extend_from_slice(b"\x0a\xff");
        assert!(validate(Kind::Ip, &bytes).is_err());
    }
}
