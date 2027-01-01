//! Controller origin checks apply before request bodies, mutations and WS upgrades.
//! A preflight is answered here and never reaches an authenticated handler.
use crate::runtime::Runtime;
use anyhow::{Result, ensure};
use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

const REQUEST_PRIVATE: &str = "access-control-request-private-network";
const ALLOW_PRIVATE: &str = "access-control-allow-private-network";
const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const HEADERS: &[&str] = &["Content-Type", "Authorization", "Origin"];

pub(crate) type Origins = Vec<String>;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct CorsConfig {
    allow_origins: Option<Origins>,
    #[serde(default)]
    allow_private_network: bool,
}

pub(crate) struct Cors {
    origins: Origins,
    private: bool,
}

// Accept serialized origins only. Reject URL parser repairs, encoded hosts,
// credentials, multiple origins and paths, even when '*' was explicitly set.
fn canonical(raw: &str) -> Option<String> {
    let (_, authority) = raw.split_once("://")?;
    if !raw.is_ascii()
        || authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '%', '\\', ',', '*'])
    {
        return None;
    }
    let url = reqwest::Url::parse(raw).ok()?;
    let default_port = match url.scheme() {
        "https" => Some(":443"),
        "http" => Some(":80"),
        "tauri" => None,
        _ => return None,
    };
    let host = url.host_str()?;
    if !meow_common::is_valid_host(host) || url.port() == Some(0) {
        return None;
    }
    let mut origin = format!("{}://{}", url.scheme(), host.to_ascii_lowercase());
    if let Some(port) = url.port() {
        origin.push_str(&format!(":{port}"));
    }
    let candidate = default_port
        .and_then(|port| raw.strip_suffix(port))
        .unwrap_or(raw);
    candidate.eq_ignore_ascii_case(&origin).then_some(origin)
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

// Only plain HTTP runs here. A domain supplied through Host alone cannot
// authorize a foreign site through DNS rebinding.
fn same_origin(headers: &HeaderMap, origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    let Some(host) = one(headers, "host") else {
        return false;
    };
    authority.parse::<http::uri::Authority>().is_ok_and(|a| {
        let matches = authority.eq_ignore_ascii_case(host)
            || (a.port().is_none()
                && host
                    .strip_suffix(":80")
                    .is_some_and(|h| authority.eq_ignore_ascii_case(h)));
        matches
            && (a.host().eq_ignore_ascii_case("localhost")
                || meow_common::metadata_ip_literal(a.host()).is_some_and(|ip| ip.is_loopback()))
    })
}

impl Cors {
    pub(crate) fn compile(nested: Option<&CorsConfig>, legacy: Option<&Origins>) -> Result<Self> {
        fn normalize(entries: &Origins) -> Result<Origins> {
            let mut origins = Vec::with_capacity(entries.len());
            for entry in entries {
                origins.push(if entry == "*" {
                    entry.clone()
                } else {
                    canonical(entry)
                        .ok_or_else(|| anyhow::anyhow!("invalid controller CORS origin"))?
                });
            }
            origins.sort_unstable();
            origins.dedup();
            Ok(origins)
        }
        let primary = nested
            .and_then(|n| n.allow_origins.as_ref())
            .map(normalize)
            .transpose()?;
        let fallback = legacy.map(normalize).transpose()?;
        if let (Some(a), Some(b)) = (&primary, &fallback) {
            ensure!(a == b, "conflicting controller CORS origin lists");
        }
        Ok(Self {
            origins: primary.or(fallback).unwrap_or_default(),
            private: nested.is_some_and(|n| n.allow_private_network),
        })
    }

    pub(super) fn describe(&self, config: &mut Value) {
        config["external-controller-cors"] = json!({
            "allow-origins": self.origins, "allow-private-network": self.private
        });
        config["cors-allow-origins"] = json!(self.origins);
    }

    fn grant(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        let raw = one(headers, "origin")?;
        if self.origins.first().is_some_and(|o| o == "*") {
            canonical(raw)?;
            return Some(HeaderValue::from_static("*"));
        }
        // Browser-serialized allowlist entries were validated when loading
        // the profile. Their steady-state path needs no URL parse or allocation.
        if self
            .origins
            .binary_search_by(|o| o.as_str().cmp(raw))
            .is_ok()
        {
            return headers.get(header::ORIGIN).cloned();
        }
        let origin = canonical(raw)?;
        if self.origins.binary_search(&origin).is_ok() || same_origin(headers, &origin) {
            return headers.get(header::ORIGIN).cloned();
        }
        None
    }

    fn preflight(&self, headers: &HeaderMap) -> Option<HeaderMap> {
        let origin = self.grant(headers)?;
        let method = one(headers, "access-control-request-method")?;
        let &method = METHODS.iter().find(|m| m.eq_ignore_ascii_case(method))?;
        let mut result = HeaderMap::new();
        result.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        result.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(method),
        );
        result.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("300"),
        );
        if headers.contains_key(header::ACCESS_CONTROL_REQUEST_HEADERS) {
            let requested = one(headers, "access-control-request-headers")?;
            let mut allowed = Vec::new();
            for name in requested.split(',') {
                let &key = HEADERS
                    .iter()
                    .find(|k| k.eq_ignore_ascii_case(name.trim()))?;
                if !allowed.contains(&key) {
                    allowed.push(key);
                }
            }
            result.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_str(&allowed.join(", ")).ok()?,
            );
        }
        if headers.contains_key(REQUEST_PRIVATE) {
            if !self.private || one(headers, REQUEST_PRIVATE)? != "true" {
                return None;
            }
            result.insert(ALLOW_PRIVATE, HeaderValue::from_static("true"));
        }
        Some(result)
    }
}

pub(super) async fn handle(
    State(runtime): State<Arc<Runtime>>,
    req: Request,
    next: Next,
) -> Response {
    let preflight = req.method() == Method::OPTIONS
        && req.headers().contains_key(header::ORIGIN)
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut response = if !req.headers().contains_key(header::ORIGIN) {
        next.run(req).await
    } else if preflight {
        match runtime.current().cors.preflight(req.headers()) {
            Some(headers) => (StatusCode::OK, headers).into_response(),
            None => StatusCode::FORBIDDEN.into_response(),
        }
    } else {
        // Keep no engine snapshot alive across a long-lived request.
        let grant = runtime.current().cors.grant(req.headers());
        if let Some(origin) = grant {
            let allowed = METHODS.contains(&req.method().as_str());
            let mut resp = next.run(req).await;
            if allowed {
                resp.headers_mut()
                    .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            }
            resp
        } else {
            StatusCode::FORBIDDEN.into_response()
        }
    };
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if preflight {
        for name in [
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
            "Access-Control-Request-Private-Network",
        ] {
            headers.append(header::VARY, HeaderValue::from_static(name));
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(origin: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static(origin));
        h
    }

    #[test]
    fn config_aliases_must_agree_after_normalization() {
        let config: CorsConfig = serde_json::from_value(json!({
            "allow-origins": ["https://PANEL.test:443", "tauri://localhost", "https://panel.test"],
            "allow-private-network": true,
        }))
        .unwrap();
        let legacy = vec!["tauri://localhost".into(), "https://panel.test".into()];
        let cors = Cors::compile(Some(&config), Some(&legacy)).unwrap();
        assert!(cors.private);
        assert_eq!(cors.origins.len(), 2);
        assert!(cors.grant(&headers("https://panel.test")).is_some());
        assert!(cors.grant(&headers("https://panel.test:444")).is_none());
        assert!(cors.grant(&headers("http://panel.test")).is_none());
        assert!(cors.grant(&headers("tauri://localhost")).is_some());
        assert!(Cors::compile(Some(&config), Some(&vec!["*".into()])).is_err());
        assert!(Cors::compile(None, Some(&vec!["https://*.test".into()])).is_err());
    }

    #[test]
    fn same_origin_needs_the_matching_loopback_authority() {
        let cors = Cors::compile(None, None).unwrap();
        for (origin, host, expected) in [
            ("http://127.0.0.1:9090", "127.0.0.1:9090", true),
            ("http://[::1]:9090", "[::1]:9090", true),
            ("http://localhost", "localhost:80", true),
            ("http://localhost:9090", "localhost:9090:80", false),
            ("http://localhost:9090", "localhost:9091", false),
            ("http://localhost:9090", "127.0.0.1:9090", false),
            ("https://localhost", "localhost", false),
            ("http://attacker.test", "attacker.test", false),
        ] {
            let mut h = headers(origin);
            h.insert(header::HOST, HeaderValue::from_static(host));
            assert_eq!(cors.grant(&h).is_some(), expected, "{origin} {host}");
            h.append(header::HOST, HeaderValue::from_static(host));
            assert!(cors.grant(&h).is_none());
        }
    }

    #[test]
    fn wildcard_is_opt_in_and_only_matches_one_valid_origin() {
        let valid = headers("https://panel.test");
        assert!(
            Cors::compile(None, Some(&vec![]))
                .unwrap()
                .grant(&valid)
                .is_none()
        );
        let cors = Cors::compile(None, Some(&vec!["*".into()])).unwrap();
        assert_eq!(cors.grant(&valid).unwrap(), "*");
        for origin in [
            "*",
            "null",
            "file://localhost",
            "http://",
            "http://localhost:0",
            "https://panel.test:65536",
            "https://panel.test:",
            "https://panel.test/",
            "https://panel.test#fragment",
            "https://panel.test?query",
            "https://@panel.test",
            "https://panel.test@other.test",
            "https://p%61nel.test",
            "https://127.1",
            "https://panel.test,https://other.test",
            "https://panel.test https://other.test",
        ] {
            assert!(cors.grant(&headers(origin)).is_none(), "{origin}");
        }
        let mut repeated = valid;
        repeated.append(
            header::ORIGIN,
            HeaderValue::from_static("https://panel.test"),
        );
        assert!(cors.grant(&repeated).is_none());
    }

    #[test]
    fn preflight_is_all_or_nothing_and_private_network_is_opt_in() {
        let mut cors = Cors::compile(None, Some(&vec!["https://panel.test".into()])).unwrap();
        let mut h = headers("https://panel.test");
        h.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("patch"),
        );
        h.insert(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("authorization, CONTENT-type"),
        );
        let grant = cors.preflight(&h).unwrap();
        assert_eq!(grant[header::ACCESS_CONTROL_ALLOW_METHODS], "PATCH");
        assert_eq!(
            grant[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "Authorization, Content-Type"
        );
        assert!(!grant.contains_key(ALLOW_PRIVATE));
        assert!(!grant.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
        h.insert(REQUEST_PRIVATE, HeaderValue::from_static("true"));
        assert!(cors.preflight(&h).is_none());
        cors.private = true;
        assert_eq!(cors.preflight(&h).unwrap()[ALLOW_PRIVATE], "true");
        h.insert(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("Authorization, X-Unsupported"),
        );
        assert!(cors.preflight(&h).is_none());
        h.remove(header::ACCESS_CONTROL_REQUEST_HEADERS);
        h.append(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("GET"),
        );
        assert!(cors.preflight(&h).is_none());
    }
}
