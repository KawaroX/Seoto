//! Local Clash controller. A TCP token never grants access to a Unix
//! endpoint: the latter authenticates the kernel-reported process UID.
mod cors;
mod dns;
mod logs;
#[cfg(windows)]
mod pipe;
mod providers;

use crate::{Engine, runtime::Runtime};
use anyhow::{Result, ensure};
use axum::body::Bytes;
use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    },
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
pub(crate) use cors::{Cors, CorsConfig, Origins};
pub use logs::{log, set_log_level};
use meow_common::Proxy;
use meow_proxy::health;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

struct Control {
    runtime: Arc<Runtime>,
    traffic: Mutex<Rate>,
    feed_epoch: tokio::time::Instant,
}
type App = Arc<Control>;
type ApiError = (StatusCode, Json<Value>);
fn error(code: StatusCode, msg: &str) -> ApiError {
    (code, Json(json!({"message":msg})))
}

fn bearer_matches(headers: &http::HeaderMap, secret: &[u8]) -> bool {
    let mut auth = headers.get_all(header::AUTHORIZATION).iter();
    let Some(token) = auth
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
    else {
        return false;
    };
    auth.next().is_none() && !secret.is_empty() && bool::from(token.ct_eq(secret))
}

async fn bearer(State(secret): State<Arc<str>>, req: Request, next: Next) -> Response {
    if !bearer_matches(req.headers(), secret.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(unix)]
mod local {
    use super::*;
    use axum::{
        extract::{ConnectInfo, connect_info::Connected},
        serve::IncomingStream,
    };
    use std::{
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    };
    use tokio::net::UnixListener;

    #[derive(Clone)]
    struct Peer(Option<u32>);
    impl Connected<IncomingStream<'_, UnixListener>> for Peer {
        fn connect_info(connection: IncomingStream<'_, UnixListener>) -> Self {
            Self(connection.io().peer_cred().ok().map(|cred| cred.uid()))
        }
    }

    #[derive(Clone)]
    struct Socket {
        path: PathBuf,
        dev: u64,
        ino: u64,
    }
    impl Socket {
        fn metadata(&self) -> Option<fs::Metadata> {
            fs::symlink_metadata(&self.path)
                .ok()
                .filter(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == (self.dev, self.ino))
        }
        fn authorized(&self, peer: Option<u32>) -> bool {
            self.metadata()
                .is_some_and(|m| m.mode() & 0o7777 == 0o600 && Some(m.uid()) == peer)
        }
    }
    struct Guard(Socket);
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.0.metadata().is_some() {
                let _ = fs::remove_file(&self.0.path);
            }
        }
    }
    fn bind_private(path: PathBuf) -> Result<(UnixListener, Guard)> {
        ensure!(
            path.is_absolute(),
            "the controller socket path must be absolute"
        );
        // bind(2) atomically refuses an occupied name, including symlinks
        // and stale sockets. Only publish our listener after chmod succeeds.
        let raw = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let listener = UnixListener::bind(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.file_type().is_socket(),
            "controller path changed during bind"
        );
        let guard = Guard(Socket {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        });
        // SAFETY: the C string lives through the syscall. Do not follow a
        // symlink substituted between bind and the permission change.
        if unsafe {
            libc::fchmodat(
                libc::AT_FDCWD,
                raw.as_ptr(),
                0o600,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(
            guard.0.authorized(Some(meta.uid())),
            "invalid socket ownership or permissions"
        );
        Ok((listener, guard))
    }
    fn bind(path: PathBuf) -> Result<(UnixListener, Guard)> {
        // A Verge service can chown the socket as soon as it sees the path.
        // Publish a fully permissioned socket atomically, never clobbering a
        // running controller or an unrelated file, even on startup races.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::sync::atomic::AtomicUsize;
            static SERIAL: AtomicUsize = AtomicUsize::new(0);
            let dst = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            let parent = path
                .parent()
                .ok_or_else(|| anyhow::anyhow!("invalid socket path"))?;
            for _ in 0..32 {
                let serial = SERIAL.fetch_add(1, Relaxed);
                let tmp = parent.join(format!(".r{:x}-{serial:x}", std::process::id()));
                if tmp == path {
                    continue;
                }
                let src = std::ffi::CString::new(tmp.as_os_str().as_bytes())?;
                let (listener, mut guard) = match bind_private(tmp) {
                    Err(e)
                        if e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                    {
                        continue;
                    }
                    result => result?,
                };
                // SAFETY: both strings are valid for this non-retaining syscall.
                #[cfg(target_os = "macos")]
                let result =
                    unsafe { libc::renamex_np(src.as_ptr(), dst.as_ptr(), libc::RENAME_EXCL) };
                #[cfg(target_os = "linux")]
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        src.as_ptr(),
                        libc::AT_FDCWD,
                        dst.as_ptr(),
                        libc::RENAME_NOREPLACE,
                    )
                };
                if result != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                guard.0.path = path;
                ensure!(
                    guard.0.metadata().is_some(),
                    "controller path changed during publication"
                );
                return Ok((listener, guard));
            }
            anyhow::bail!("cannot reserve a private controller socket")
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        bind_private(path)
    }
    async fn owner(State(socket): State<Arc<Socket>>, req: Request, next: Next) -> Response {
        // A privileged Verge service may transfer the original socket to
        // the desktop user. Check the current owner on every HTTP request.
        let uid = req
            .extensions()
            .get::<ConnectInfo<Peer>>()
            .and_then(|peer| peer.0.0);
        if !socket.authorized(uid) {
            return StatusCode::FORBIDDEN.into_response();
        }
        next.run(req).await
    }
    pub(super) fn clear_abandoned(path: &std::path::Path) -> Result<()> {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return Ok(());
        };
        let socket = Socket {
            path: path.to_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
        };
        let uid = unsafe { libc::geteuid() };
        if socket.authorized(Some(uid))
            && std::os::unix::net::UnixStream::connect(path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
            && socket.authorized(Some(uid))
        {
            fs::remove_file(path)?;
        }
        Ok(())
    }
    pub(super) async fn serve(path: PathBuf, router: Router) -> Result<()> {
        let (listener, guard) = bind(path)?;
        let app = router.layer(middleware::from_fn_with_state(
            Arc::new(guard.0.clone()),
            owner,
        ));
        axum::serve(listener, app.into_make_service_with_connect_info::<Peer>()).await?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[tokio::test]
        async fn unix_refuses_collisions_and_checks_original_inode() {
            let path = std::env::temp_dir().join(format!("seoto-{}.sock", std::process::id()));
            let (_listener, guard) = bind(path.clone()).unwrap();
            let uid = fs::symlink_metadata(&path).unwrap().uid();
            assert!(guard.0.authorized(Some(uid)));
            assert!(!guard.0.authorized(None));
            assert!(!guard.0.authorized(Some(uid.wrapping_add(1))));
            assert!(bind(path.clone()).is_err());
            assert!(guard.0.authorized(Some(uid)));
            fs::remove_file(&path).unwrap();
            let (_replacement, other) = bind(path.clone()).unwrap();
            assert!(!guard.0.authorized(Some(uid)));
            drop(guard);
            assert!(path.exists());
            drop(other);
            assert!(!path.exists());
        }
    }
}

fn routes() -> Router<App> {
    Router::new()
        .route("/", get(|| async { Json(json!({"hello":"Seoto"})) }))
        .route("/version", get(version))
        .route(
            "/configs",
            get(configs)
                .patch(patch)
                .put(reload)
                .layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/rules", get(rules))
        .route(
            "/rules/disable",
            axum::routing::patch(disable_rules).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/logs", get(logs::subscribe))
        .route("/dns/query", get(dns::query).post(dns::query_body))
        .route("/cache/dns/flush", post(dns::flush))
        .route("/cache/fakeip/flush", post(dns::flush_fakeip))
        .route("/providers/{kind}", get(providers::list))
        .route(
            "/providers/{kind}/{name}",
            get(providers::get).put(providers::refresh),
        )
        .route(
            "/providers/proxies/{name}/healthcheck",
            get(providers::check),
        )
        .route(
            "/providers/proxies/{provider}/{name}",
            get(providers::member),
        )
        .route(
            "/providers/proxies/{provider}/{name}/healthcheck",
            get(providers::delay),
        )
        .route("/restart", post(unsupported))
        .route("/upgrade", post(unsupported))
        .route("/upgrade/ui", post(unsupported))
        .route("/upgrade/geo", post(refresh_geo))
        .route("/configs/geo", post(refresh_geo))
        .route("/proxies", get(proxies))
        .route("/group", get(groups))
        .route("/group/{name}", get(group))
        .route("/group/{name}/delay", get(group_delay))
        .route("/proxies/{name}", get(proxy).put(select).delete(unfix))
        .route("/proxies/{name}/delay", get(delay))
        .route("/connections", get(feed).delete(close_all))
        .route("/connections/{id}", get(connection).delete(close_one))
        .route("/traffic", get(feed))
        .route("/memory", get(feed))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

pub async fn serve(
    runtime: Arc<Runtime>,
    tcp: Option<SocketAddr>,
    unix: Option<PathBuf>,
    secret: String,
) -> Result<()> {
    let rate = Rate::new(&runtime.current());
    let state = Arc::new(Control {
        runtime: runtime.clone(),
        traffic: Mutex::new(rate),
        feed_epoch: tokio::time::Instant::now(),
    });
    let router = routes().with_state(state);

    let tcp_app = router.clone();
    let tcp_runtime = runtime.clone();
    let tcp_server = async move {
        if let Some(addr) = tcp {
            ensure!(
                addr.ip().is_loopback(),
                "TCP controller must bind a loopback address"
            );
            ensure!(
                !secret.trim().is_empty(),
                "TCP controller requires a nonempty secret"
            );
            let listener = tokio::net::TcpListener::bind(addr).await?;
            // Only a validated preflight terminates before bearer auth.
            let app = tcp_app
                .layer(middleware::from_fn_with_state(
                    Arc::<str>::from(secret),
                    bearer,
                ))
                .layer(middleware::from_fn_with_state(tcp_runtime, cors::handle));
            axum::serve(listener, app).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let unix_server = async move {
        if let Some(path) = unix {
            #[cfg(unix)]
            if runtime.ebbline() {
                local::clear_abandoned(&path)?;
            }
            #[cfg(unix)]
            local::serve(
                path,
                router.layer(middleware::from_fn_with_state(runtime, cors::handle)),
            )
            .await?;
            #[cfg(windows)]
            pipe::serve(
                path,
                router.layer(middleware::from_fn_with_state(runtime, cors::handle)),
            )
            .await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(tcp_server, unix_server)?;
    Ok(())
}

async fn version() -> Json<Value> {
    Json(json!({
        "version": concat!("v", env!("CARGO_PKG_VERSION"),"-seoto"),
        "core":"seoto",
        "meta": true,
        "premium": false,
    }))
}

async fn configs(State(app): State<App>) -> Json<Value> {
    let mut config = app.runtime.configs();
    app.runtime.current().cors.describe(&mut config);
    Json(config)
}

async fn unsupported() -> ApiError {
    error(
        StatusCode::NOT_IMPLEMENTED,
        "this operation is not supported by Seoto",
    )
}

async fn refresh_geo(State(app): State<App>) -> Result<StatusCode, ApiError> {
    app.runtime.refresh_geo().await.map_err(|_| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not update geographic databases",
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

fn body<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid request body"))
}

async fn patch(State(app): State<App>, bytes: Bytes) -> Result<StatusCode, ApiError> {
    let patch: Value = body(&bytes)?;
    if !patch.is_object() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "expected a configuration object",
        ));
    }
    app.runtime.patch(patch).await.map_err(|err| {
        // Keep controller responses generic. On synthetic test profiles
        // expose the local OS failure category only.
        if crate::VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
            crate::diagnose(&err);
            if let Some(os) = err
                .downcast_ref::<std::io::Error>()
                .and_then(|e| e.raw_os_error())
            {
                eprintln!("controller update failed with OS code {os}");
            }
        }
        error(
            StatusCode::BAD_REQUEST,
            "could not apply configuration patch",
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Update {
    path: Option<PathBuf>,
    payload: Option<String>,
}
#[derive(Deserialize)]
struct Force {
    force: Option<bool>,
}
async fn reload(
    State(app): State<App>,
    Query(q): Query<Force>,
    bytes: Bytes,
) -> Result<StatusCode, ApiError> {
    let req: Update = if bytes.is_empty() {
        Update::default()
    } else {
        body(&bytes)?
    };
    let path = req.path.filter(|p| !p.as_os_str().is_empty());
    let payload = req.payload.filter(|p| !p.is_empty());
    if path.is_some() && payload.is_some() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "choose either path or payload",
        ));
    }
    app.runtime
        .reload(path, payload, q.force.unwrap_or(false))
        .await
        .map_err(|_| error(StatusCode::BAD_REQUEST, "could not reload configuration"))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rules(State(app): State<App>) -> Response {
    #[derive(Serialize)]
    struct Listing<T> {
        rules: T,
    }
    let e = app.runtime.current();
    Json(Listing {
        rules: e.rules.display(),
    })
    .into_response()
}

async fn disable_rules(State(app): State<App>, body: Bytes) -> Result<StatusCode, ApiError> {
    let changes = serde_json::from_slice::<Option<HashMap<i64, Option<bool>>>>(&body)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid rule switches"))?
        .unwrap_or_default();
    app.runtime
        .disable_rules(changes)
        .await
        .map_err(|_| error(StatusCode::BAD_REQUEST, "could not apply rule switches"))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn close_all(State(app): State<App>) -> StatusCode {
    app.runtime.connections.close_all();
    StatusCode::NO_CONTENT
}

async fn close_one(State(app): State<App>, Path(id): Path<String>) -> StatusCode {
    // Closing an already finished transfer is idempotent for dashboards.
    let _ = app.runtime.connections.close(&id);
    StatusCode::NO_CONTENT
}

async fn connection(
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<crate::flows::Row>, ApiError> {
    app.runtime
        .connections
        .get(&id)
        .map(Json)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "connection not found"))
}

// Serialize each row straight into the response. A dashboard polling a large
// profile should never materialize two full JSON trees of all proxy histories.
struct Description<'a>(&'a dyn Proxy, &'a str);
impl Serialize for Description<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let p = self.0;
        let mut info = serializer.serialize_map(None)?;
        info.serialize_entry("name", p.name())?;
        info.serialize_entry("provider-name", self.1)?;
        let delay = p.last_delay();
        if delay > 0 {
            info.serialize_entry("delay", &delay)?;
        }
        info.serialize_entry("type", &p.adapter_type().to_string())?;
        info.serialize_entry("udp", &p.support_udp())?;
        info.serialize_entry("alive", &p.alive())?;
        info.serialize_entry("history", &p.delay_history())?;
        if let Some(members) = p.member_proxies() {
            let names: Vec<_> = members.iter().map(|m| m.name()).collect();
            info.serialize_entry("all", &names)?;
            if let Some(lb) = p
                .as_any()
                .and_then(|a| a.downcast_ref::<meow_proxy::LoadBalanceGroup>())
            {
                // Balancers and relays do not have one selected member.
                // /connections reports the actual picks for each flow.
                info.serialize_entry("strategy", lb.strategy())?;
            } else if let Some(current) = p.current() {
                info.serialize_entry("now", &current)?;
            }
            if let Some(url) = p.test_url() {
                info.serialize_entry("testUrl", url)?;
            }
            if let Some(status) = p.expected_status() {
                info.serialize_entry("expectedStatus", status)?;
            }
            if let Some(fixed) = p.selection().and_then(|s| s.fixed()) {
                info.serialize_entry("fixed", &fixed)?;
            }
            if let Some(display) = p.group_display() {
                info.serialize_entry("hidden", &display.hidden)?;
                info.serialize_entry("icon", &display.icon)?;
            }
        }
        info.end()
    }
}

#[derive(Serialize)]
struct Listings<T> {
    proxies: T,
}
struct ProxyMap<'a>(&'a Engine);
impl Serialize for ProxyMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.map.iter().map(|(name, p)| {
            (
                name.as_str(),
                Description(
                    p.as_ref(),
                    self.0
                        .providers
                        .provider_for_proxy(name)
                        .unwrap_or_default(),
                ),
            )
        }))
    }
}
fn lookup<'a>(engine: &'a Engine, name: &str) -> Result<&'a Arc<dyn Proxy>, ApiError> {
    engine
        .map
        .get(name)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "proxy not found"))
}
async fn proxies(State(app): State<App>) -> Response {
    Json(Listings {
        proxies: ProxyMap(&app.runtime.current()),
    })
    .into_response()
}
async fn groups(State(app): State<App>) -> Response {
    group_listing(&app.runtime.current())
}
fn group_listing(e: &Engine) -> Response {
    let map = &e.map;
    let members = map
        .get("GLOBAL")
        .and_then(|p| p.member_proxies())
        .unwrap_or_default();
    // By default GLOBAL follows subscription order. An explicit GLOBAL may
    // omit entire groups, which should still be present in the controller.
    let mut order = indexmap::IndexMap::new();
    for p in members.iter().chain(map.values()) {
        if p.group_display().is_some() && p.name() != "GLOBAL" {
            order.insert(p.name(), Description(p.as_ref(), ""));
        }
    }
    let mut proxies: Vec<_> = order.into_values().collect();
    if let Some(global) = map.get("GLOBAL").filter(|p| p.group_display().is_some()) {
        proxies.push(Description(global.as_ref(), ""));
    }
    Json(Listings { proxies }).into_response()
}
async fn proxy(State(app): State<App>, Path(name): Path<String>) -> Result<Response, ApiError> {
    let e = app.runtime.current();
    Ok(Json(Description(
        lookup(&e, &name)?.as_ref(),
        e.providers.provider_for_proxy(&name).unwrap_or_default(),
    ))
    .into_response())
}
async fn group(State(app): State<App>, Path(name): Path<String>) -> Result<Response, ApiError> {
    let e = app.runtime.current();
    let p = lookup(&e, &name)?;
    if p.group_display().is_none() {
        return Err(error(StatusCode::NOT_FOUND, "group not found"));
    }
    Ok(Json(Description(p.as_ref(), "")).into_response())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pick {
    name: String,
}
async fn select(
    State(app): State<App>,
    Path(name): Path<String>,
    bytes: Bytes,
) -> Result<StatusCode, ApiError> {
    let req: Pick = body(&bytes)?;
    app.runtime
        .select(&name, Some(&req.name))
        .await
        .map_err(|_| error(StatusCode::BAD_REQUEST, "unknown group or member"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn unfix(State(app): State<App>, Path(name): Path<String>) -> Result<StatusCode, ApiError> {
    app.runtime
        .select(&name, None)
        .await
        .map_err(|_| error(StatusCode::BAD_REQUEST, "group cannot be unfixed"))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct Probe {
    url: Option<String>,
    timeout: Option<u64>,
    #[serde(alias = "expected-status")]
    expected: Option<String>,
}
impl Probe {
    fn settings<'a>(
        &'a self,
        p: &'a dyn Proxy,
    ) -> Result<(&'a str, Option<&'a str>, Duration), ApiError> {
        let url = self
            .url
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| p.test_url())
            .unwrap_or("https://www.gstatic.com/generate_204");
        let expected = self
            .expected
            .as_deref()
            .or_else(|| p.expected_status())
            .filter(|s| !s.is_empty());
        let timeout = self.timeout.unwrap_or(5000);
        if !(1..=300_000).contains(&timeout)
            || url.len() > 4096
            || url.bytes().any(|b| b <= 32 || b == 127)
            || !health::is_valid_probe_url(url)
            || expected.is_some_and(|s| health::validate_expected_status(s).is_err())
        {
            return Err(error(StatusCode::BAD_REQUEST, "invalid delay parameters"));
        }
        Ok((url, expected, Duration::from_millis(timeout)))
    }
}
async fn delay(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(q): Query<Probe>,
) -> Result<Json<Value>, ApiError> {
    let e = app.runtime.current();
    let p = lookup(&e, &name)?;
    probe(p, &q).await
}
async fn probe(p: &Arc<dyn Proxy>, q: &Probe) -> Result<Json<Value>, ApiError> {
    let (url, expected, timeout) = q.settings(p.as_ref())?;
    let delay = health::probe_and_record(p, url, expected, timeout)
        .await
        .map_err(|err| match err {
            health::UrlTestError::Timeout => error(StatusCode::GATEWAY_TIMEOUT, "probe timed out"),
            health::UrlTestError::Transport(_) => {
                error(StatusCode::SERVICE_UNAVAILABLE, "probe failed")
            }
        })?;
    Ok(Json(json!({"delay":delay})))
}
async fn group_delay(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(q): Query<Probe>,
) -> Result<Json<HashMap<String, u16>>, ApiError> {
    let e = app.runtime.current();
    let p = lookup(&e, &name)?;
    let (url, expected, timeout) = q.settings(p.as_ref())?;
    let members = p
        .member_proxies()
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "not a group"))?;
    let probes = members
        .into_iter()
        .map(|m| (m.name().to_owned(), m))
        .collect();
    let result = health::probe_many_bounded(probes, url, expected, timeout, 4).await;
    Ok(Json(result.into_iter().collect()))
}

// Sample only when requested. Several dashboards sharing a subscription
// interval should not each reset the other's traffic counters.
struct Rate {
    at: Instant,
    previous: [u64; 2],
    per_second: [u64; 2],
}
impl Rate {
    fn new(e: &Engine) -> Self {
        Self {
            at: Instant::now(),
            previous: [e.up.load(Relaxed), e.down.load(Relaxed)],
            per_second: [0, 0],
        }
    }
    fn sample(&mut self, now: Instant, totals: [u64; 2]) -> [u64; 2] {
        let elapsed = now.saturating_duration_since(self.at);
        if elapsed >= Duration::from_millis(250) {
            self.per_second = std::array::from_fn(|i| {
                (totals[i].saturating_sub(self.previous[i]) as f64 / elapsed.as_secs_f64()).round()
                    as u64
            });
            self.previous = totals;
            self.at = now;
        }
        self.per_second
    }
}

#[cfg(target_os = "macos")]
fn usage() -> Option<libc::rusage_info_v0> {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v0>::uninit();
    // SAFETY: RUSAGE_INFO_V0 requests exactly the allocated struct. Read
    // its resident byte count only after the kernel reports success.
    unsafe {
        let ok = libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V0,
            info.as_mut_ptr().cast(),
        );
        (ok == 0).then(|| info.assume_init())
    }
}
#[cfg(target_os = "macos")]
fn rss() -> Option<u64> {
    usage().map(|u| u.ri_resident_size)
}
#[cfg(target_os = "macos")]
fn memory() -> Value {
    let usage = usage();
    #[cfg(feature = "heap-audit")]
    crate::heap_audit::snapshot();
    json!({
        "inuse": usage.as_ref().map(|u| u.ri_resident_size),
        "oslimit": 0, "metric": "rss",
        "physicalFootprint": usage.as_ref().map(|u| u.ri_phys_footprint),
        "interruptWakeups": usage.as_ref().map(|u| u.ri_interrupt_wkups),
        "packageIdleWakeups": usage.as_ref().map(|u| u.ri_pkg_idle_wkups),
        "h3Connections": meow_proxy::xhttp_h3::established_connections()
    })
}
#[cfg(not(target_os = "macos"))]
fn memory() -> Value {
    json!({"inuse":rss(),"oslimit":0,"metric":"rss"})
}
#[cfg(target_os = "linux")]
fn rss() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_ascii_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })?
        .checked_mul(1024)
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn rss() -> Option<u64> {
    None
}

#[derive(Clone, Copy)]
enum Feed {
    Traffic,
    Connections,
    Memory,
}
fn next_feed(
    epoch: tokio::time::Instant,
    now: tokio::time::Instant,
    period: Duration,
) -> tokio::time::Instant {
    // Subscription periods are validated integer milliseconds in 100..=60000.
    let ticks = now.saturating_duration_since(epoch).as_millis() / period.as_millis();
    epoch + Duration::from_millis(((ticks + 1) * period.as_millis()) as u64)
}
impl Feed {
    fn snapshot(self, app: &Control) -> String {
        match self {
            Self::Traffic => {
                let e = app.runtime.current();
                let mut rate = app
                    .traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let [up_total, down_total] = [e.up.load(Relaxed), e.down.load(Relaxed)];
                let [up, down] = rate.sample(Instant::now(), [up_total, down_total]);
                json!({"up":up,"down":down,"upTotal":up_total,"downTotal":down_total}).to_string()
            }
            Self::Connections => serde_json::to_string(&app.runtime.connections.snapshot(rss()))
                .expect("connection data serializes"),
            Self::Memory => memory().to_string(),
        }
    }

    async fn watch(self, app: App, mut socket: WebSocket, period: Duration) {
        // Push an immediate snapshot, then align subscribers to a common
        // clock. Traffic, connections and memory normally have the same
        // period. Staggered GUI requests should not wake the core three times.
        if !send(&mut socket, self.snapshot(&app)).await {
            return;
        }
        let first = next_feed(app.feed_epoch, tokio::time::Instant::now(), period);
        let mut ticks = tokio::time::interval_at(first, period);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                incoming=socket.recv()=>match incoming {
                    None|Some(Err(_))|Some(Ok(Message::Close(_)))=>break,
                    Some(Ok(_))=>continue,
                },
                _=ticks.tick()=>{
                    if !send(&mut socket,self.snapshot(&app)).await {break;}
                }
            }
        }
    }
}
#[derive(Deserialize)]
struct FeedQuery {
    interval: Option<u64>,
    #[cfg(target_os = "macos")]
    allocator: Option<bool>,
}
type Upgrade = Result<WebSocketUpgrade, WebSocketUpgradeRejection>;

fn prepare(upgrade: WebSocketUpgrade) -> WebSocketUpgrade {
    upgrade
        .read_buffer_size(4096)
        .write_buffer_size(4096)
        .max_frame_size(16 * 1024)
        .max_message_size(16 * 1024)
}
async fn send(socket: &mut WebSocket, text: String) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(10),
            socket.send(Message::Text(text.into()))
        )
        .await,
        Ok(Ok(()))
    )
}

async fn feed(
    State(app): State<App>,
    uri: http::Uri,
    Query(q): Query<FeedQuery>,
    headers: http::HeaderMap,
    ws: Upgrade,
) -> Response {
    let feed = match uri.path() {
        "/traffic" => Feed::Traffic,
        "/connections" => Feed::Connections,
        "/memory" => Feed::Memory,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let millis = q.interval.unwrap_or(1000);
    if !(100..=60_000).contains(&millis) {
        return error(StatusCode::BAD_REQUEST, "interval must be 100–60000 ms").into_response();
    }
    match ws {
        Ok(upgrade) => prepare(upgrade)
            .on_upgrade(move |socket| feed.watch(app, socket, Duration::from_millis(millis))),
        // The unmodified desktop client reads one JSON value per HTTP chunk.
        Err(_)
            if matches!(feed, Feed::Traffic)
                && app.runtime.ebbline()
                && headers.get(header::HOST).is_some_and(|h| h == "core") =>
        {
            let period = Duration::from_millis(millis);
            let first = next_feed(app.feed_epoch, tokio::time::Instant::now(), period);
            let mut ticks = tokio::time::interval_at(first, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let body = futures::stream::unfold((ticks, true), move |(mut ticks, initial)| {
                let app = app.clone();
                async move {
                    if !initial {
                        ticks.tick().await;
                    }
                    let line = Feed::Traffic.snapshot(&app) + "\n";
                    Some((Ok::<_, std::convert::Infallible>(line), (ticks, false)))
                }
            });
            (
                [(header::CONTENT_TYPE, "application/json")],
                axum::body::Body::from_stream(body),
            )
                .into_response()
        }
        // Only an explicit one-shot diagnostic request walks malloc zones.
        // Normal dashboard subscriptions never incur this cost.
        #[cfg(target_os = "macos")]
        Err(_) if matches!(feed, Feed::Memory) && q.allocator == Some(true) => {
            let mut value = memory();
            let mut stats = std::mem::MaybeUninit::<libc::malloc_statistics_t>::zeroed();
            // SAFETY: a null zone requests aggregate statistics and the
            // output points to writable storage for one malloc_statistics_t.
            let stats = unsafe {
                libc::malloc_zone_statistics(std::ptr::null_mut(), stats.as_mut_ptr());
                stats.assume_init()
            };
            value["allocator"] = json!({
                "inUse": stats.size_in_use, "allocated": stats.size_allocated,
                "blocks": stats.blocks_in_use
            });
            Json(value).into_response()
        }
        Err(_) => (
            [(header::CONTENT_TYPE, "application/json")],
            feed.snapshot(&app),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn subscriptions_share_a_tick_without_delaying_the_first_frame() {
        let base = tokio::time::Instant::now();
        let period = Duration::from_secs(1);
        for ms in [0, 147, 811, 999] {
            assert_eq!(
                next_feed(base, base + Duration::from_millis(ms), period),
                base + period
            );
        }
        assert_eq!(next_feed(base, base + period, period), base + 2 * period);
        assert_eq!(
            next_feed(base, base + period, Duration::from_millis(150)),
            base + Duration::from_millis(1050)
        );
    }

    #[test]
    fn all_control_paths_coexist() {
        let _ = routes();
    }
    #[tokio::test]
    async fn offline_controller_describes_all_groups_including_non_global_members() {
        let mut profile = serde_json::from_value(json!({
            "proxy-groups":[
                {"name":"pick","type":"select","proxies":["DIRECT","REJECT"]},
                {"name":"GLOBAL","type":"select","proxies":["DIRECT"]}
            ],
            "rules":["MATCH,pick"]
        }))
        .unwrap();
        let (engine, _) = Engine::load(&mut profile, std::path::Path::new("."), true)
            .await
            .unwrap();
        engine.map["pick"]
            .selection()
            .unwrap()
            .set("REJECT")
            .await
            .unwrap();
        let entries = serde_json::to_value(ProxyMap(&engine)).unwrap();
        assert_eq!(entries["DIRECT"]["provider-name"], "");
        assert_eq!(entries["pick"]["now"], "REJECT");
        assert_eq!(entries["GLOBAL"]["now"], "DIRECT");
        assert_eq!(entries["pick"]["all"], json!(["DIRECT", "REJECT"]));
        let body = group_listing(&engine).into_body();
        let bytes = axum::body::to_bytes(body, 8192).await.unwrap();
        let groups: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(groups["proxies"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn tcp_requires_one_nonempty_matching_bearer() {
        let mut headers = http::HeaderMap::new();
        assert!(!bearer_matches(&headers, b""));
        headers.insert(header::AUTHORIZATION, "Bearer good".parse().unwrap());
        assert!(bearer_matches(&headers, b"good"));
        assert!(!bearer_matches(&headers, b"wrong"));
        headers.append(header::AUTHORIZATION, "Bearer good".parse().unwrap());
        assert!(!bearer_matches(&headers, b"good"));
    }
    #[test]
    fn traffic_is_a_rate_and_subscribers_share_the_sample() {
        let now = Instant::now();
        let mut rate = Rate {
            at: now,
            previous: [300, 100],
            per_second: [0, 0],
        };
        assert_eq!(
            rate.sample(now + Duration::from_secs(2), [500, 130]),
            [100, 15]
        );
        assert_eq!(
            rate.sample(now + Duration::from_secs(2), [550, 140]),
            [100, 15]
        );
        assert_eq!(
            rate.sample(now + Duration::from_secs(3), [550, 140]),
            [50, 10]
        );
    }
}
