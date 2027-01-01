use super::*;
use hickory_proto::rr::{Name, Record, RecordType};
use meow_dns::Resolver;

#[derive(Deserialize)]
pub(super) struct Lookup {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    kind: Option<String>,
}

fn not_available() -> ApiError {
    error(StatusCode::BAD_GATEWAY, "DNS query failed")
}

fn records(out: &mut Value, key: &str, records: &[Record]) {
    if !records.is_empty() {
        out[key] = Value::Array(
            records
                .iter()
                .map(|rr| {
                    json!({
                        "name":rr.name.to_string(), "type":u16::from(rr.record_type()),
                        "TTL":rr.ttl, "data":rr.data.to_string()
                    })
                })
                .collect(),
        );
    }
}

async fn lookup(resolver: &Resolver, query: Lookup) -> Result<Json<Value>, ApiError> {
    let invalid = || error(StatusCode::BAD_REQUEST, "invalid DNS question");
    let kind = query
        .kind
        .as_deref()
        .filter(|kind| !kind.is_empty())
        .unwrap_or("A")
        .to_ascii_uppercase();
    let ty = kind.parse::<RecordType>().map_err(|_| invalid())?;
    if matches!(ty, RecordType::AXFR | RecordType::IXFR | RecordType::OPT) {
        return Err(invalid());
    }
    let host = query
        .name
        .strip_suffix('.')
        .unwrap_or(&query.name)
        .to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b <= 32 || b == 127) {
        return Err(invalid());
    }
    let mut name = Name::from_ascii(&host).map_err(|_| invalid())?;
    name.set_fqdn(true);
    let fqdn = name.to_string();
    let mut out = json!({
        "Question":[{"Name":fqdn, "Qtype":u16::from(ty), "Qclass":1}],
        "Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false
    });
    if matches!(ty, RecordType::A | RecordType::AAAA) {
        // Diagnostics must report real resolver results even under fake-IP.
        // This API returns an address set, not per-RR TTLs. Do not advertise
        // a fabricated cache lifetime to a downstream consumer.
        let ips = resolver
            .resolve_ips(&host)
            .await
            .map_err(|_| not_available())?
            .unwrap_or_default();
        let answers: Vec<_> = ips
            .into_iter()
            .filter(|ip| ip.is_ipv4() == (ty == RecordType::A))
            .map(|ip| json!({"name":fqdn,"type":u16::from(ty),"TTL":0,"data":ip}))
            .collect();
        if !answers.is_empty() {
            out["Answer"] = Value::Array(answers);
        }
    } else {
        let msg = resolver
            .forward_generic(&host, &name, ty)
            .await
            .ok_or_else(not_available)?;
        let meta = &msg.metadata;
        out["Status"] = u16::from(meta.response_code).into();
        out["TC"] = meta.truncation.into();
        out["RD"] = meta.recursion_desired.into();
        out["RA"] = meta.recursion_available.into();
        out["AD"] = meta.authentic_data.into();
        out["CD"] = meta.checking_disabled.into();
        records(&mut out, "Answer", &msg.answers);
        records(&mut out, "Authority", &msg.authorities);
        records(&mut out, "Additional", &msg.additionals);
    }
    Ok(Json(out))
}

pub(super) async fn query(
    State(app): State<App>,
    Query(q): Query<Lookup>,
) -> Result<Json<Value>, ApiError> {
    let e = app.runtime.current();
    query_engine(&e, q).await
}

async fn query_engine(e: &Engine, q: Lookup) -> Result<Json<Value>, ApiError> {
    if !e.dns_enabled {
        return Err(error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DNS section is disabled",
        ));
    }
    let _permit = e
        .dns_limit
        .try_acquire()
        .map_err(|_| error(StatusCode::TOO_MANY_REQUESTS, "DNS busy"))?;
    tokio::time::timeout(Duration::from_secs(15), lookup(&e.resolver, q))
        .await
        .map_err(|_| error(StatusCode::GATEWAY_TIMEOUT, "DNS query timed out"))?
}

pub(super) async fn query_body(
    app: State<App>,
    Json(q): Json<Lookup>,
) -> Result<Json<Value>, ApiError> {
    query(app, Query(q)).await
}

pub(super) async fn flush(State(app): State<App>) -> StatusCode {
    app.runtime.current().resolver.clear_cache();
    StatusCode::NO_CONTENT
}

pub(super) async fn flush_fakeip(State(app): State<App>) -> Result<StatusCode, ApiError> {
    app.runtime
        .current()
        .resolver
        .flush_fake_ip()
        .map_err(|_| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to flush fake IPs",
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_dns_rejects_before_capacity_or_resolution() {
        let mut profile = serde_json::from_value(json!({
            "dns": {"enable":false, "use-system-hosts":false},
            "rules":["MATCH,DIRECT"]
        }))
        .unwrap();
        let (engine, _) = Engine::load(&mut profile, std::path::Path::new("."), true)
            .await
            .unwrap();
        engine.dns_limit.close();
        for body in [json!({}), json!({"name":"localhost","type":"A"})] {
            let q = serde_json::from_value(body).unwrap();
            let (status, Json(body)) = query_engine(&engine, q).await.unwrap_err();
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(body, json!({"message":"DNS section is disabled"}));
        }
    }

    #[tokio::test]
    async fn diagnostics_filter_families_and_reject_unsupported_questions() {
        let resolver = Resolver::from_clients(vec![], true);
        resolver.preload_cache(
            "host.example",
            &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            Duration::from_secs(30),
        );
        let q = |kind: &str| Lookup {
            name: "Host.Example.".into(),
            kind: Some(kind.into()),
        };
        for (kind, ip) in [
            ("", "192.0.2.1"),
            ("A", "192.0.2.1"),
            ("aaaa", "2001:db8::1"),
        ] {
            let Json(result) = lookup(&resolver, q(kind)).await.unwrap();
            assert_eq!(result["Answer"].as_array().unwrap().len(), 1);
            assert_eq!(result["Answer"][0]["data"], ip);
            assert_eq!(result["Question"][0]["Name"], "host.example.");
        }
        for kind in ["AXFR", "BOGUS"] {
            assert_eq!(
                lookup(&resolver, q(kind)).await.unwrap_err().0,
                StatusCode::BAD_REQUEST
            );
        }
    }
}
