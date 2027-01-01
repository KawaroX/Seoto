//! A validator belongs to one committed provider representation. Keep it in
//! the generation, so a rejected update cannot change future requests.
use reqwest::header::{ETAG, HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

#[derive(Clone)]
pub(super) struct Validator {
    pub tag: HeaderValue,
    pub checked: SystemTime,
    identity: [u8; 32],
}

impl Validator {
    pub fn new(key: &str, bytes: &[u8], tag: HeaderValue) -> Self {
        Self {
            tag,
            checked: SystemTime::now(),
            identity: identity(key, bytes),
        }
    }
    pub fn matches(&self, key: &str, bytes: &[u8]) -> bool {
        self.identity == identity(key, bytes)
    }
}

// The cache key includes the provider URL, request headers and identity.
// Also bind the bytes so a replaced file never inherits a stale validator.
fn identity(key: &str, data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(key.as_bytes())
        .chain_update(data)
        .finalize()
        .into()
}

pub(super) fn tag(headers: &HeaderMap) -> Option<HeaderValue> {
    let v = headers.get(ETAG)?;
    let raw = v.as_bytes();
    if raw.len() > 1024 || headers.get_all(ETAG).iter().count() != 1 {
        return None;
    }
    let quoted = raw.strip_prefix(b"W/").unwrap_or(raw);
    let inner = quoted.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    inner
        .iter()
        .all(|&c| c == 0x21 || (0x23..=0x7e).contains(&c) || c >= 0x80)
        .then(|| v.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_single_quoted_validators_are_reused() {
        for (raw, ok) in [
            (r#""abcd""#, true),
            (r#"W/"one""#, true),
            ("*", false),
            (r#""one","two""#, false),
            ("W/no", false),
            (r#""a b""#, false),
        ] {
            let mut h = HeaderMap::new();
            h.insert(ETAG, raw.parse().unwrap());
            assert_eq!(tag(&h).is_some(), ok);
            h.append(ETAG, raw.parse().unwrap());
            assert!(tag(&h).is_none());
        }
        let v = Validator::new("source", b"one", HeaderValue::from_static("\"token\""));
        assert!(v.matches("source", b"one"));
        assert!(!v.matches("other", b"one"));
        assert!(!v.matches("source", b"two"));
    }
}
