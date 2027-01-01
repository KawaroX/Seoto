//! Opt-in, bounded inspection of the first local TCP request. The caller owns
//! the replay prefix even when the peer sends only part of a request.
use crate::rules::{in_ranges, merge_ranges};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use meow_common::{
    metadata_ip_literal,
    sniffer::{SniffResult, http::inspect_http, tls::inspect_tls},
};
use meow_trie::DomainTrie;
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use std::{collections::BTreeMap, io, net::IpAddr, ops::ControlFlow, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_PREFIX: usize = 64 * 1024;
const WINDOW: Duration = Duration::from_secs(1);

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Config {
    pub enable: bool,
    parse_pure_ip: Option<bool>,
    force_dns_mapping: Option<bool>,
    override_destination: Option<bool>,
    sniff: Option<BTreeMap<String, Option<Protocol>>>,
    sniffing: Option<Vec<String>>,
    port_whitelist: Option<Vec<Port>>,
    force_domain: Option<Vec<String>>,
    skip_domain: Option<Vec<String>>,
    skip_src_address: Option<Vec<String>>,
    skip_dst_address: Option<Vec<String>>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
struct Protocol {
    ports: Option<Vec<Port>>,
    override_destination: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Port {
    Number(u16),
    Text(String),
}

impl Port {
    fn span(&self) -> Result<(u16, u16)> {
        let parse = |s: &str| {
            ensure!(s.bytes().all(|b| b.is_ascii_digit()), "invalid sniff port");
            s.parse::<u16>().context("invalid sniff port")
        };
        let (lo, hi) = match self {
            Self::Number(n) => (*n, *n),
            Self::Text(s) => {
                let s = s.trim();
                let (a, b) = s.split_once('-').unwrap_or((s, s));
                (parse(a)?, parse(b)?)
            }
        };
        ensure!(lo > 0 && lo <= hi, "invalid sniff port range");
        Ok((lo, hi))
    }
}

struct Ports {
    spans: Box<[(u16, u16)]>,
    replace: bool,
}

impl Ports {
    fn check(&self, port: u16) -> Option<bool> {
        in_ranges(&self.spans, port).then_some(self.replace)
    }
}

struct Networks {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl Networks {
    fn compile(addresses: &[String]) -> Result<Self> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for raw in addresses {
            match raw
                .trim()
                .parse::<IpNet>()
                .context("invalid sniff skip CIDR")?
            {
                IpNet::V4(net) => v4.push((net.network().into(), net.broadcast().into())),
                IpNet::V6(net) => v6.push((net.network().into(), net.broadcast().into())),
            }
        }
        Ok(Self {
            v4: merge_ranges(v4),
            v6: merge_ranges(v6),
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => in_ranges(&self.v4, ip.into()),
            IpAddr::V6(ip) => in_ranges(&self.v6, ip.into()),
        }
    }
}

struct Domains {
    trie: DomainTrie<()>,
    // The compact trie handles exact names and ordinary leading wildcards.
    // A '*' in a different label (e.g. '+.foo.*') matches one label only.
    other: Box<[SmolStr]>,
}

impl Domains {
    fn compile(entries: &[String]) -> Result<Self> {
        let mut trie = DomainTrie::new();
        let mut other = Vec::new();
        for raw in entries {
            let s = raw.trim();
            let pattern = s.strip_suffix('.').unwrap_or(s);
            let base = pattern
                .strip_prefix("+.")
                .or_else(|| pattern.strip_prefix('.'))
                .unwrap_or(pattern);
            // Some widely used profiles include a literal "Mijia Cloud".
            // Only validated DNS hosts can ever be adopted from the wire.
            ensure!(
                !base.is_empty()
                    && base.len() <= 253
                    && base.split('.').all(|label| {
                        label == "*"
                            || (!label.is_empty()
                                && label.len() <= 63
                                && label.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' ')
                                }))
                    }),
                "invalid sniff domain pattern"
            );
            if pattern.strip_prefix("*.").unwrap_or(pattern).contains('*') {
                other.push(SmolStr::new(pattern));
            } else {
                ensure!(trie.insert(pattern, ()), "invalid sniff domain pattern");
            }
        }
        trie.seal();
        Ok(Self {
            trie,
            other: other.into(),
        })
    }

    fn matches(&self, name: &str) -> bool {
        self.trie.search(name).is_some()
            || self.other.iter().any(|pattern| {
                let mut labels = name.trim_end_matches('.').rsplit('.');
                for part in pattern.rsplit('.') {
                    match part {
                        "+" => return true,
                        "" => return labels.next().is_some(),
                        _ if !labels
                            .next()
                            .is_some_and(|v| part == "*" || part.eq_ignore_ascii_case(v)) =>
                        {
                            return false;
                        }
                        _ => {}
                    }
                }
                labels.next().is_none()
            })
    }
}

pub struct Policy {
    http: Option<Ports>,
    tls: Option<Ports>,
    pure_ip: bool,
    mapping: bool,
    force: Domains,
    skip: Domains,
    src: Networks,
    dst: Networks,
}

impl Config {
    pub fn compile(&self) -> Result<Option<Box<Policy>>> {
        if !self.enable {
            return Ok(None);
        }
        let (mut http, mut tls) = (None, None);
        let mut add = |name: &str, ports: &[Port], replace: Option<bool>| -> Result<()> {
            let mut spans = ports.iter().map(Port::span).collect::<Result<Vec<_>>>()?;
            let (slot, default) = if name.eq_ignore_ascii_case("http") {
                (&mut http, 80)
            } else if name.eq_ignore_ascii_case("tls") {
                (&mut tls, 443)
            } else if name.eq_ignore_ascii_case("quic") {
                return Ok(()); // No UDP inspection.
            } else {
                bail!("unknown sniffer protocol");
            };
            ensure!(slot.is_none(), "duplicate sniffer protocol");
            if spans.is_empty() {
                spans.push((default, default));
            }
            *slot = Some(Ports {
                spans: merge_ranges(spans),
                replace: replace.or(self.override_destination).unwrap_or(true),
            });
            Ok(())
        };
        if let Some(spec) = self.sniff.as_ref().filter(|m| !m.is_empty()) {
            for (name, protocol) in spec {
                let p = protocol.as_ref();
                add(
                    name,
                    p.and_then(|p| p.ports.as_deref()).unwrap_or_default(),
                    p.and_then(|p| p.override_destination),
                )?;
            }
        } else {
            for name in self.sniffing.as_deref().unwrap_or_default() {
                add(
                    name,
                    self.port_whitelist.as_deref().unwrap_or_default(),
                    None,
                )?;
            }
        }
        Ok(Some(Box::new(Policy {
            http,
            tls,
            pure_ip: self.parse_pure_ip.unwrap_or(true),
            mapping: self.force_dns_mapping.unwrap_or(true),
            force: Domains::compile(self.force_domain.as_deref().unwrap_or_default())?,
            skip: Domains::compile(self.skip_domain.as_deref().unwrap_or_default())?,
            src: Networks::compile(self.skip_src_address.as_deref().unwrap_or_default())?,
            dst: Networks::compile(self.skip_dst_address.as_deref().unwrap_or_default())?,
        })))
    }
}

#[derive(Clone, Copy)]
pub struct Inspect {
    http: Option<bool>,
    tls: Option<bool>,
}

pub struct Hint {
    pub host: SmolStr,
    pub override_destination: bool,
}

impl Policy {
    pub fn eligible(
        &self,
        src: IpAddr,
        dst: Option<IpAddr>,
        domain: &str,
        mapped: bool,
        port: u16,
    ) -> Option<Inspect> {
        let http = self.http.as_ref().and_then(|p| p.check(port));
        let tls = self.tls.as_ref().and_then(|p| p.check(port));
        if http.is_none() && tls.is_none() {
            return None;
        }
        // A real DNS mapping, an explicit name (including reverse-mapped
        // fake IP) and a bare address are three separate admission cases.
        let wanted = if domain.is_empty() {
            self.pure_ip && dst.is_some()
        } else {
            (mapped && self.mapping) || self.force.matches(domain)
        };
        (wanted && !self.src.contains(src) && !dst.is_some_and(|ip| self.dst.contains(ip)))
            .then_some(Inspect { http, tls })
    }

    // Both stream and record readers replay everything they consumed. Only
    // the shared inspection window is capped, never an authenticated record.
    fn inspect_prefix(
        &self,
        inspect: Inspect,
        prefix: &[u8],
        previous: usize,
    ) -> ControlFlow<Option<Hint>> {
        let bytes = &prefix[..prefix.len().min(MAX_PREFIX)];
        let (result, replace) = match (bytes[0], inspect.tls, inspect.http) {
            (0x16, Some(replace), _) => (inspect_tls(bytes), replace),
            (0x16, None, _) | (_, _, None) => return ControlFlow::Break(None),
            (_, _, Some(replace)) => (http_request(bytes, previous), replace),
        };
        match result {
            SniffResult::NeedMore if bytes.len() < MAX_PREFIX => ControlFlow::Continue(()),
            SniffResult::NeedMore | SniffResult::NoMatch => ControlFlow::Break(None),
            SniffResult::Host(host) => {
                let host = match host.strip_suffix('.') {
                    Some(s) => SmolStr::new(s),
                    None => host,
                };
                if metadata_ip_literal(&host).is_some() || self.skip.matches(&host) {
                    return ControlFlow::Break(None);
                }
                ControlFlow::Break(Some(Hint {
                    host,
                    override_destination: replace,
                }))
            }
        }
    }

    pub async fn read<S: AsyncRead + Unpin>(
        &self,
        inspect: Inspect,
        stream: &mut S,
    ) -> io::Result<(Vec<u8>, Option<Hint>)> {
        let mut prefix = Vec::with_capacity(2048);
        let mut limited = stream.take(MAX_PREFIX as u64);
        // The deadline covers the entire gather. Cancellation drops only the
        // pending read: previously consumed bytes stay in the caller's prefix.
        let gather = async {
            while prefix.len() < MAX_PREFIX {
                let previous = prefix.len();
                match limited.read_buf(&mut prefix).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) => match error.kind() {
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::TimedOut => break,
                        _ => return Err(error),
                    },
                }
                if let ControlFlow::Break(hint) = self.inspect_prefix(inspect, &prefix, previous) {
                    return Ok(hint);
                }
            }
            Ok::<_, io::Error>(None)
        };
        let hint = tokio::time::timeout(WINDOW, gather)
            .await
            .unwrap_or(Ok(None))?;
        Ok((prefix, hint))
    }

    fn append_record(
        &self,
        inspect: Inspect,
        prefix: &mut Vec<u8>,
        packet: &mut Vec<u8>,
    ) -> ControlFlow<Option<Hint>> {
        let previous = prefix.len();
        if previous == 0 {
            // Most requests fit in one record. Keep that allocation directly.
            std::mem::swap(prefix, packet);
        } else {
            prefix.append(packet);
        }
        self.inspect_prefix(inspect, prefix, previous)
    }

    /// Returns (replay prefix, routing hint, clean EOF). The caller continues
    /// with this same reader and packet on timeout. An incomplete VMess frame
    /// stays with the reader and contributes no plaintext until authenticated.
    pub async fn read_records(
        &self,
        inspect: Inspect,
        reader: &mut meow_proxy::vmess::server::Reader<tokio::net::TcpStream>,
        packet: &mut Vec<u8>,
    ) -> io::Result<(Vec<u8>, Option<Hint>, bool)> {
        let mut prefix = Vec::new();
        let gather = async {
            while reader.read_record(packet).await? {
                if let ControlFlow::Break(hint) = self.append_record(inspect, &mut prefix, packet) {
                    return Ok((hint, false));
                }
            }
            Ok::<_, io::Error>((None, true))
        };
        let (hint, eof) = tokio::time::timeout(WINDOW, gather)
            .await
            .unwrap_or(Ok((None, false)))?;
        Ok((prefix, hint, eof))
    }
}

// inspect_http intentionally accepts a partial request as soon as it sees
// Host. For routing we need the *complete* header block to exclude a second
// Host in a later segment. Scan each byte once, including across reads.
fn http_request(bytes: &[u8], previous: usize) -> SniffResult {
    for i in previous..bytes.len() {
        if bytes[i] == b'\n' && (bytes[..i].ends_with(b"\n") || bytes[..i].ends_with(b"\n\r")) {
            return inspect_http(&bytes[..=i]);
        }
    }
    if previous < 8
        && matches!(
            inspect_http(&bytes[..bytes.len().min(64)]),
            SniffResult::NoMatch
        )
    {
        return SniffResult::NoMatch;
    }
    SniffResult::NeedMore
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn config(text: &str) -> Config {
        serde_saphyr::from_str(text).unwrap()
    }

    fn policy(text: &str) -> Box<Policy> {
        config(text).compile().unwrap().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn bare(p: &Policy, port: u16) -> Option<Inspect> {
        p.eligible(ip("127.0.0.1"), Some(ip("192.0.2.1")), "", false, port)
    }

    #[test]
    fn record_overrun_is_replayed_once_but_only_the_window_can_route() {
        let p = policy("enable: true\nsniff: {HTTP: {}}");
        let inspect = bare(&p, 80).unwrap();
        for (gap, expected) in [(4, Some("example.test")), (3, None)] {
            let mut wire = b"GET / HTTP/1.1\r\nHost: example.test\r\nX: ".to_vec();
            wire.resize(MAX_PREFIX - gap, b'x');
            wire.extend_from_slice(b"\r\n\r\nbody passed on in full");
            let mut prefix = Vec::new();
            let mut packet = wire[..2048].to_vec();
            let first = packet.as_ptr();
            assert!(
                p.append_record(inspect, &mut prefix, &mut packet)
                    .is_continue()
            );
            assert_eq!(prefix.as_ptr(), first);
            assert!(packet.is_empty());
            packet.extend_from_slice(&wire[2048..]);
            let ControlFlow::Break(hint) = p.append_record(inspect, &mut prefix, &mut packet)
            else {
                panic!("must stop inspection at the limit");
            };
            assert_eq!(hint.as_ref().map(|h| h.host.as_str()), expected);
            assert_eq!(prefix, wire);
            assert!(packet.is_empty());
        }
    }

    #[test]
    fn record_fragments_use_the_same_ambiguity_and_tls_policy() {
        let p = policy("enable: true\nsniff: {HTTP: {}, TLS: {override-destination: false}}");
        let mut prefix = Vec::new();
        let mut packet = b"GET / HTTP/1.1\r\nHost: one.test\r\n".to_vec();
        let http = bare(&p, 80).unwrap();
        assert!(
            p.append_record(http, &mut prefix, &mut packet)
                .is_continue()
        );
        packet.extend_from_slice(b"Host: two.test\r\n\r\n");
        assert!(matches!(
            p.append_record(http, &mut prefix, &mut packet),
            ControlFlow::Break(None)
        ));
        assert!(packet.is_empty());

        let tls = bare(&p, 443).unwrap();
        let wire = hello("TLS.Test.");
        let mut prefix = Vec::new();
        packet.extend_from_slice(&wire[..2]);
        assert!(p.append_record(tls, &mut prefix, &mut packet).is_continue());
        packet.extend_from_slice(&wire[2..]);
        let ControlFlow::Break(Some(hint)) = p.append_record(tls, &mut prefix, &mut packet) else {
            panic!("expected a complete TLS hint");
        };
        assert_eq!(hint.host, "tls.test");
        assert!(!hint.override_destination);
        assert_eq!(prefix, wire);
        assert!(packet.is_empty());
    }

    #[test]
    fn opt_in_and_independent_default_ports() {
        assert!(Config::default().compile().unwrap().is_none());
        assert!(config("sniff: {HTTP: {}}").compile().unwrap().is_none());
        for text in ["enable: true", "enable: true\nsniff: {QUIC: {}}"] {
            let p = policy(text);
            assert!(bare(&p, 80).is_none() && bare(&p, 443).is_none());
        }
        let p = policy("enable: true\nsniff: {http: {ports: []}, TLS: null}");
        let h = bare(&p, 80).unwrap();
        let t = bare(&p, 443).unwrap();
        assert_eq!((h.http, h.tls), (Some(true), None));
        assert_eq!((t.http, t.tls), (None, Some(true)));
        assert!(bare(&p, 8080).is_none() && bare(&p, 8443).is_none());
    }

    #[test]
    fn port_ranges_overrides_and_legacy_fallback() {
        let p = policy(
            "enable: true\noverride-destination: false\nsniffing: [tls]\nsniff:
  HTTP: {ports: [80, 8080-8089, '8088-8090', '65535']}
  tls: {ports: [8088], override-destination: true}",
        );
        for port in [80, 8080, 8088, 8090, 65535] {
            assert_eq!(bare(&p, port).unwrap().http, Some(false));
        }
        assert_eq!(bare(&p, 8088).unwrap().tls, Some(true));
        for port in [443, 8079, 8091] {
            assert!(bare(&p, port).is_none());
        }
        let legacy = policy("enable: true\nsniffing: [tls]\nport-whitelist: [8443]");
        assert!(bare(&legacy, 443).is_none());
        assert_eq!(bare(&legacy, 8443).unwrap().tls, Some(true));
    }

    #[test]
    fn invalid_active_settings_are_rejected() {
        for field in [
            "sniff: {HTTP: {ports: [0]}}",
            "sniff: {HTTP: {ports: [83-80]}}",
            "sniff: {TLS: {ports: ['1-65536']}}",
            "sniff: {TLS: {ports: ['443-']}}",
            "sniff: {other: {}}",
            "skip-src-address: [192.0.2.4]",
            "skip-dst-address: [192.0.2.0/42]",
            "force-domain: ['x..test']",
            "skip-domain: ['+.']",
        ] {
            assert!(
                config(&format!("enable: true\n{field}")).compile().is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn explicit_fake_mapped_and_pure_ip_are_distinct() {
        let p = policy(
            "enable: true\nsniff: {TLS: {}}\nparse-pure-ip: false\nforce-domain: ['+.force.test', '*.foo.test', '+.bar.*', '*']",
        );
        assert!(bare(&p, 443).is_none());
        let check = |name, mapped| {
            p.eligible(ip("127.0.0.1"), Some(ip("192.0.2.1")), name, mapped, 443)
                .is_some()
        };
        assert!(check("origin.test", true));
        assert!(!check("origin.test", false));
        for name in [
            "force.test",
            "A.FORCE.test.",
            "a.foo.test",
            "b.bar.test",
            "short",
        ] {
            assert!(check(name, false));
        }
        for name in ["foo.test", "a.b.foo.test", "bar.test.net"] {
            assert!(!check(name, false));
        }
        let p = policy("enable: true\nsniff: {TLS: {}}\nforce-dns-mapping: false");
        assert!(bare(&p, 443).is_some());
        assert!(
            p.eligible(
                ip("127.0.0.1"),
                Some(ip("192.0.2.1")),
                "origin.test",
                true,
                443
            )
            .is_none()
        );
    }

    #[test]
    fn address_exclusions_are_directional_and_apply_even_to_forced_names() {
        let p = policy(
            "enable: true\nsniff: {HTTP: {}}\nforce-domain: ['+.test']\nskip-src-address: ['192.0.2.0/24']\nskip-dst-address: ['2001:db8::/32']",
        );
        let check = |src, dst| {
            p.eligible(ip(src), Some(ip(dst)), "forced.test", false, 80)
                .is_some()
        };
        assert!(!check("::ffff:192.0.2.1", "198.51.100.1"));
        assert!(!check("198.51.100.1", "2001:db8::7"));
        assert!(check("2001:db8::7", "192.0.2.1"));
    }

    #[tokio::test]
    async fn force_applies_to_original_name_skip_to_complete_host_only() {
        let p = policy(
            "enable: true\nsniff: {HTTP: {override-destination: false}}\nforce-domain: [first.test]\nskip-domain: [first.test, '+.skip.test', 'Mijia Cloud']",
        );
        let i = p
            .eligible(ip("127.0.0.1"), None, "first.test", false, 80)
            .unwrap();
        let request = b"POST / HTTP/1.1\r\nHost: SECOND.TEST.:80\r\nX: ok\r\n\r\nbody";
        for split in [1, 2, 29, 40, request.len() - 5] {
            let mut stream = request[..split].chain(&request[split..]);
            let (prefix, hint) = p.read(i, &mut stream).await.unwrap();
            let hint = hint.unwrap();
            assert_eq!(hint.host, "second.test");
            assert!(!hint.override_destination);
            assert_eq!(prefix, request);
            assert!(prefix.capacity() < MAX_PREFIX);
        }
        for host in [
            "a.skip.test",
            "127.0.0.1",
            "[::1]:80",
            "example.test:80@other.test",
        ] {
            let wire = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let (prefix, hint) = p.read(i, &mut wire.as_bytes()).await.unwrap();
            assert!(hint.is_none());
            assert_eq!(prefix, wire.as_bytes());
        }
    }

    #[tokio::test]
    async fn incomplete_ambiguous_and_oversized_headers_cannot_redirect() {
        let p = policy("enable: true\nsniff: {HTTP: {}}");
        let i = bare(&p, 80).unwrap();
        let first = &b"GET / HTTP/1.1\r\nHost: a.test\r\n"[..];
        let extra = &b"hOsT: b.test\r\n\r\n"[..];
        for tail in [extra, &b""[..]] {
            let mut input = first.chain(tail);
            let (prefix, hint) = p.read(i, &mut input).await.unwrap();
            assert!(hint.is_none());
            assert_eq!(prefix, [first, tail].concat());
        }
        let mut wire = first.to_vec();
        wire.extend_from_slice(b"X: ");
        wire.resize(MAX_PREFIX + 1, b'a');
        wire.extend_from_slice(b"\r\n\r\n");
        let mut stream = wire.as_slice();
        let (prefix, hint) = p.read(i, &mut stream).await.unwrap();
        assert!(hint.is_none());
        assert_eq!(prefix.len(), MAX_PREFIX);
        assert_eq!([prefix.as_slice(), stream].concat(), wire);
    }

    // A minimal ClientHello split across two TLS records, then across TCP reads.
    fn hello(host: &str) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.resize(34, 0);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        let n = host.len() as u16;
        for field in [n + 9, 0, n + 5, n + 3] {
            body.extend_from_slice(&field.to_be_bytes());
        }
        body.push(0);
        body.extend_from_slice(&n.to_be_bytes());
        body.extend_from_slice(host.as_bytes());
        let mut handshake = vec![1, 0];
        handshake.extend_from_slice(&(body.len() as u16).to_be_bytes());
        handshake.extend_from_slice(&body);
        let mut wire = Vec::new();
        for part in [&handshake[..2], &handshake[2..]] {
            wire.extend_from_slice(&[22, 3, 1]);
            wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
            wire.extend_from_slice(part);
        }
        wire
    }

    #[tokio::test]
    async fn fragmented_hello_and_tcp_protocol_selection() {
        let p = policy(
            "enable: true\nsniff: {HTTP: {ports: [80, 443], override-destination: false}, TLS: {}}",
        );
        let hello = hello("TLS.Test.");
        for split in [1, 2, 7, 24, hello.len() - 1] {
            let mut stream = hello[..split].chain(&hello[split..]);
            let (prefix, hint) = p.read(bare(&p, 443).unwrap(), &mut stream).await.unwrap();
            let hint = hint.unwrap();
            assert_eq!(hint.host, "tls.test");
            assert!(hint.override_destination);
            assert_eq!(prefix, hello);
        }
        for (port, input) in [
            (80, hello.as_slice()),
            (443, &hello[..22]),
            (443, &b"SSH-2.0-test\r\n"[..]),
        ] {
            let (prefix, hint) = p.read(bare(&p, port).unwrap(), &mut &*input).await.unwrap();
            assert!(hint.is_none());
            assert_eq!(prefix, input);
        }
    }

    #[tokio::test]
    async fn stalled_fragment_returns_consumed_bytes_and_leaves_stream_usable() {
        let p = policy("enable: true\nsniff: {HTTP: {}}");
        let (mut client, mut input) = tokio::io::duplex(128);
        let part = b"GET / HTTP/1.1\r\nHost: partial.test\r\n";
        client.write_all(part).await.unwrap();
        let (prefix, hint) = p.read(bare(&p, 80).unwrap(), &mut input).await.unwrap();
        assert_eq!(prefix, part);
        assert!(hint.is_none());
        client.write_all(b"\r\n").await.unwrap();
        drop(client);
        let mut rest = Vec::new();
        input.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"\r\n");
    }
}
