//! Resolve provider membership and proxy health against the same generation.
//! Provider refreshes use the runtime's transactional reload path.
use super::*;

#[derive(Serialize)]
struct Row<'a> {
    #[serde(flatten)]
    fields: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxies: Option<Vec<Description<'a>>>,
}

fn row<'a>(e: &'a Engine, kind: &str, name: &str, mut fields: Value) -> Row<'a> {
    let proxies = if kind == "proxies" {
        if let Some(obj) = fields.as_object_mut() {
            obj.remove("proxies");
        }
        Some(
            e.providers
                .members(name)
                .unwrap_or_default()
                .iter()
                .filter_map(|key| {
                    let p = e.map.get(key)?;
                    Some(Description(
                        p.as_ref(),
                        e.providers.provider_for_proxy(key).unwrap_or_default(),
                    ))
                })
                .collect(),
        )
    } else {
        None
    };
    Row { fields, proxies }
}

fn missing() -> ApiError {
    error(StatusCode::NOT_FOUND, "provider or member not found")
}

pub(super) async fn list(
    State(app): State<App>,
    Path(kind): Path<String>,
) -> Result<Response, ApiError> {
    #[derive(Serialize)]
    struct Providers<'a> {
        providers: std::collections::BTreeMap<String, Row<'a>>,
    }
    if !matches!(kind.as_str(), "proxies" | "rules") {
        return Err(missing());
    }
    let e = app.runtime.current();
    let Value::Object(entries) = e.providers.list(&kind) else {
        return Err(missing());
    };
    let providers = entries
        .into_iter()
        .map(|(name, fields)| {
            let entry = row(&e, &kind, &name, fields);
            (name, entry)
        })
        .collect();
    Ok(Json(Providers { providers }).into_response())
}

pub(super) async fn get(
    State(app): State<App>,
    Path((kind, name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let e = app.runtime.current();
    let fields = e.providers.get(&kind, &name).ok_or_else(missing)?;
    Ok(Json(row(&e, &kind, &name, fields)).into_response())
}

pub(super) async fn refresh(
    State(app): State<App>,
    Path((kind, name)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    if !app.runtime.current().providers.contains(&kind, &name) {
        return Err(missing());
    }
    app.runtime
        .refresh(&kind, &name)
        .await
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "provider refresh failed"))?;
    Ok(StatusCode::NO_CONTENT)
}

fn proxy<'a>(e: &'a Engine, provider: &str, name: &str) -> Result<&'a Arc<dyn Proxy>, ApiError> {
    if e.providers.provider_for_proxy(name) != Some(provider) {
        return Err(missing());
    }
    e.map.get(name).ok_or_else(missing)
}

pub(super) async fn member(
    State(app): State<App>,
    Path((provider, name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let e = app.runtime.current();
    Ok(Json(Description(
        proxy(&e, &provider, &name)?.as_ref(),
        &provider,
    ))
    .into_response())
}

fn defaults(e: &Engine, provider: &str, mut q: Probe) -> Result<Probe, ApiError> {
    let info = e.providers.get("proxies", provider).ok_or_else(missing)?;
    if q.url.as_ref().is_none_or(String::is_empty) {
        q.url = info["testUrl"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(String::from);
    }
    if q.expected.is_none() {
        q.expected = info["expectedStatus"].as_str().map(String::from);
    }
    Ok(q)
}

pub(super) async fn delay(
    State(app): State<App>,
    Path((provider, name)): Path<(String, String)>,
    Query(q): Query<Probe>,
) -> Result<Json<Value>, ApiError> {
    let e = app.runtime.current();
    let p = proxy(&e, &provider, &name)?;
    let q = defaults(&e, &provider, q)?;
    probe(p, &q).await
}

pub(super) async fn check(
    State(app): State<App>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let e = app.runtime.current();
    let q = defaults(&e, &name, Probe::default())?;
    let members = e.providers.members(&name).ok_or_else(missing)?;
    // A provider without an associated health-check URL has nothing to run.
    if q.url.is_some()
        && let Some(first) = members.first()
    {
        let (url, expected, timeout) = q.settings(proxy(&e, &name, first)?.as_ref())?;
        let probes = members
            .iter()
            .filter_map(|id| Some((id.to_string(), e.map.get(id)?.clone())))
            .collect();
        let _ = health::probe_many_bounded(probes, url, expected, timeout, 4).await;
    }
    Ok(StatusCode::NO_CONTENT)
}
