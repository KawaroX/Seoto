use super::source::Payload;
use super::*;
use crate::rules::{Decision, Query, SetData};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

fn query<'a>(host: &'a str, ips: &'a [IpAddr]) -> Query<'a> {
    Query {
        host,
        ips,
        resolved: false,
        port: 443,
        udp: false,
        process: Some(""),
        ..Default::default()
    }
}

#[tokio::test]
async fn inline_groups_and_named_rule_sets() {
    let mut p: Profile = serde_saphyr::from_str(
        r#"
proxies:
  - { name: static, type: socks5 }
proxy-providers:
  selected:
    type: inline
    filter: '^(?!skip)'
    override:
      additional-prefix: 'pre-'
      udp: true
    payload:
      - { name: first, type: vless }
      - { name: other, type: socks5, dialer-proxy: first }
      - { name: skip, type: vless }
proxy-groups:
  - { name: selectedOnly, type: select, use: [selected, selected], exclude-type: socks5 }
  - { name: withStatic, type: select, proxies: [DIRECT], include-all: true, exclude-filter: other }
  - { name: allProviders, type: select, include-all-providers: true }
rule-providers:
  domains:
    type: inline
    behavior: domain
    payload: ['+.example.test',exact.test]
  addresses:
    type: inline
    behavior: ipcidr
    payload: ['192.0.2.0/24','2001:db8::/32']
  conditions:
    type: inline
    behavior: classical
    payload: ['DOMAIN-KEYWORD,local', 'AND,((NETWORK,UDP),(GEOIP,XY))']
rules:
  - RULE-SET,domains,selectedOnly
  - RULE-SET,addresses,withStatic,no-resolve
  - RULE-SET,conditions,allProviders
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let (catalog, rules) = load(&mut p, Path::new("."), true, None).await.unwrap();
    assert_eq!(
        catalog.members("selected").unwrap(),
        ["pre-first", "pre-other"]
    );
    assert_eq!(catalog.provider_for_proxy("pre-first"), Some("selected"));
    assert_eq!(p.proxies[2]["dialer-proxy"], "pre-first");
    assert_eq!(p.proxies[2]["udp"], true);
    assert_eq!(p.proxy_groups[0].proxies, ["pre-first"]);
    assert_eq!(p.proxy_groups[1].proxies, ["DIRECT", "static", "pre-first"]);
    assert_eq!(p.proxy_groups[2].proxies, ["pre-first", "pre-other"]);
    assert!(catalog.next_refresh().is_none());
    assert_eq!(catalog.list("rules")["domains"]["ruleCount"], 2);
    assert_eq!(
        catalog.get("rules", "addresses").unwrap()["behavior"],
        "IPCIDR"
    );
    assert!(catalog.contains("proxies", "selected"));
    assert!(rules.needs_geoip());
    let geo = |_: IpAddr, country: &str| country == "XY";
    let (route, trace) = rules.decide_traced(&query("sub.example.test", &[]), geo);
    assert_eq!(route, Decision::Route("selectedOnly"));
    assert_eq!(trace, Some(("RuleSet", "domains")));
    assert_eq!(
        rules.decide(&query("sub.exact.test", &[]), geo),
        Decision::Route("DIRECT")
    );
    let ips = ["2001:db8::11".parse().unwrap()];
    assert_eq!(
        rules.decide(&query("", &ips), geo),
        Decision::Route("withStatic")
    );
    let mut udp = query("outside.test", &[]);
    udp.udp = true;
    assert_eq!(rules.decide(&udp, geo), Decision::Resolve);
    udp.ips = &ips;
    udp.resolved = true;
    assert_eq!(rules.decide(&udp, geo), Decision::Route("allProviders"));
    let mut rows = serde_json::to_value(rules.display()).unwrap();
    let extra = rows[0].as_object_mut().unwrap().remove("extra").unwrap();
    assert_eq!(extra["disabled"], false);
    assert_eq!(extra["hitCount"], 1);
    assert_ne!(extra["hitAt"], "1970-01-01T00:00:00Z");
    assert_eq!(
        rows[0],
        json!({"index":0,"type":"RuleSet","payload":"domains","proxy":"selectedOnly","size":2})
    );
    assert_eq!(rows[3]["payload"], "");
}

#[test]
fn classical_dns_is_lazy_and_no_resolve_propagates() {
    let spec = Spec {
        behavior: Some("classical".into()),
        format: Some("text".into()),
        ..Default::default()
    };
    let (_, _, set) = rulesets::parse(
        &spec,
        Payload::Bytes(b"# comment\nDOMAIN-SUFFIX,example.test\nIP-CIDR,192.0.2.0/24\n".to_vec()),
        &mut SiteIndex::new(Path::new(".")),
    )
    .unwrap();
    let sets = Sets::from([("rules".to_string(), Arc::new(set))]);
    let lines = [
        "DOMAIN,z.test,other",
        "AND,((NETWORK,TCP),(RULE-SET,rules)),test,no-resolve",
        "RULE-SET,rules,last",
    ];
    let rules = Rules::with_sets(
        &lines.map(String::from),
        &sets,
        &mut SiteIndex::new(Path::new(".")),
    )
    .unwrap();
    let geo = |_: IpAddr, _: &str| false;
    assert_eq!(
        rules.decide(&query("x.example.test", &[]), geo),
        Decision::Route("test")
    );
    assert_eq!(
        rules.decide(&query("new.test", &[]), geo),
        Decision::Resolve
    );
    let addresses = [IpAddr::from([192, 0, 2, 1])];
    let q = Query {
        resolved: true,
        ..query("new.test", &addresses)
    };
    assert_eq!(rules.decide(&q, geo), Decision::Route("last"));
    assert!(Rules::compile(&["RULE-SET,missing,DIRECT".to_string()]).is_err());
    let rows = serde_json::to_value(rules.display()).unwrap();
    assert_eq!(rows[0]["type"], "Domain");
    assert_eq!(rows[1]["payload"], "((Network,TCP) && (RuleSet,rules))");
}

#[test]
fn plain_yaml_and_subscription_uri_conversion() {
    let (_, _, set) = rulesets::parse(
        &Spec {
            behavior: Some("ipcidr".into()),
            ..Default::default()
        },
        Payload::Bytes(b"payload:\n  - 192.0.2.0/25\n  - 192.0.2.128/25\n".to_vec()),
        &mut SiteIndex::new(Path::new(".")),
    )
    .unwrap();
    let SetData::Ips { v4, .. } = set.data else {
        panic!()
    };
    assert_eq!(v4.len(), 1);
    let list = subscription::parse(
        &Spec::default(),
        Payload::Bytes(b"proxies:\n  - {name: x, type: vless}\n".to_vec()),
    )
    .unwrap();
    assert_eq!(list[0]["type"], "vless");
    let encoded=STANDARD.encode("vless://test@proxy.invalid:443?security=tls&type=xhttp&alpn=h3&mode=stream-up&path=%2Ftest&ech=example.test#Test%20Proxy\n");
    let list = subscription::parse(&Spec::default(), Payload::Bytes(encoded.into_bytes())).unwrap();
    assert_eq!(list[0]["name"], "Test Proxy");
    assert_eq!(list[0]["xhttp-opts"]["path"], "/test");
    assert_eq!(list[0]["ech-opts"]["enable"], true);
    assert_eq!(list[0]["alpn"], json!(["h3"]));
}

#[test]
fn encoded_links_preserve_transport_options_and_reject_external_plugins() {
    let auth = STANDARD.encode("aes-128-gcm:p:a:ss");
    let ss = format!(
        "ss://{auth}@proxy.invalid:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.invalid#SS"
    );
    let legacy = STANDARD.encode("aes-128-gcm:user@pass@[2001:db8::1]:443");
    let vm = STANDARD.encode(
        json!({
            "v":"2", "ps":"Demo", "id":"00112233-4455-6677-8899-aabbccddeeff",
            "net":"ws", "tls":"tls", "host":"cdn.invalid", "path":"/ws",
            "port":"443", "add":"proxy.invalid", "aid":"0"
        })
        .to_string(),
    );
    let raw = format!(
        "{ss}\nss://{legacy}#Old\nvmess://{vm}\ntrojan://pa%3Ass@proxy.invalid:443?type=grpc&serviceName=Demo#Trojan\nhttps://user:pass@proxy.invalid#HTTP"
    );
    let nodes = subscription::parse(&Spec::default(), Payload::Bytes(raw.into_bytes())).unwrap();
    assert_eq!(nodes[0]["password"], "p:a:ss");
    assert_eq!(nodes[0]["plugin"], "obfs");
    assert_eq!(
        nodes[0]["plugin-opts"],
        json!({"mode":"http","host":"cdn.invalid"})
    );
    assert_eq!(nodes[1]["server"], "2001:db8::1");
    assert_eq!(nodes[1]["password"], "user@pass");
    assert_eq!(nodes[2]["ws-opts"]["headers"]["Host"], "cdn.invalid");
    assert_eq!(nodes[2]["tls"], true);
    assert_eq!(nodes[2]["alterId"], 0);
    assert_eq!(nodes[3]["grpc-opts"]["grpc-service-name"], "Demo");
    assert_eq!(nodes[3]["password"], "pa:ss");
    assert_eq!(nodes[4]["port"], 443);
    assert_eq!(nodes[4]["tls"], true);
    assert_eq!(nodes[4]["udp"], false);
    for plugin in ["external", "v2ray-plugin%3Bcert%3D%2Ftmp%2Fcert"] {
        let raw = format!("ss://{auth}@proxy.invalid:8388/?plugin={plugin}#SS");
        assert!(subscription::parse(&Spec::default(), Payload::Bytes(raw.into_bytes())).is_err());
    }
}

fn frame(id: u8) -> Vec<u8> {
    let mut v = b"MRS\x01".to_vec();
    v.push(id);
    v.extend(1i64.to_be_bytes());
    v.extend(0i64.to_be_bytes());
    v.push(1);
    v
}
fn read_mrs(raw: &[u8], behavior: &str) -> Result<super::super::rules::RuleSet> {
    let bytes = zstd::stream::encode_all(raw, 1)?;
    rulesets::parse(
        &Spec {
            behavior: Some(behavior.to_string()),
            format: Some("mrs".into()),
            ..Default::default()
        },
        Payload::Bytes(bytes),
        &mut SiteIndex::new(Path::new(".")),
    )
    .map(|(_, _, set)| set)
}

#[test]
fn mrs_domain_suffix_and_mapped_ip_ranges() {
    let mut domains = frame(0);
    // Reversed x.+, both the apex "x" and suffix wildcard are leaves.
    for value in [1u64, 0b1010, 1, 0b1101010, 3] {
        domains.extend(value.to_be_bytes());
    }
    domains.extend(b"x.+");
    let SetData::Domains(tree) = read_mrs(&domains, "domain").unwrap().data else {
        panic!()
    };
    assert!(tree.search("x").is_some());
    assert!(tree.search("sub.x").is_some());
    assert!(tree.search("notx").is_none());
    assert!(read_mrs(&domains, "ipcidr").is_err());
    let mut ips = frame(1);
    ips.extend(1u64.to_be_bytes());
    for n in [2, 75] {
        ips.extend(Ipv4Addr::new(192, 0, 2, n).to_ipv6_mapped().octets());
    }
    let SetData::Ips { v4, v6 } = read_mrs(&ips, "ipcidr").unwrap().data else {
        panic!()
    };
    assert_eq!(&*v4, &[(0xc0000202u32, 0xc000024bu32)]);
    assert!(v6.is_empty());
    ips.pop();
    assert!(read_mrs(&ips, "ipcidr").is_err());
    let mut bad = frame(0);
    bad.extend(i64::MAX.to_be_bytes());
    assert!(read_mrs(&bad, "domain").is_err());
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "seoto-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn geosite_lists_work_in_classical_and_top_level_rules() {
    let dir = Scratch::new();
    let profile = || {
        serde_json::from_value::<Profile>(json!({
            "rule-providers":{"local":{"type":"inline","behavior":"classical","payload":["GEOSITE,XX"]}},
            "rules":["RULE-SET,local,first","GEOSITE,!xx,second","MATCH,last"]
        })).unwrap()
    };
    assert!(load(&mut profile(), &dir.0, true, None).await.is_err());
    // Single protobuf GeoSite list XX with a domain-suffix entry for x.test.
    std::fs::write(
        dir.0.join("geosite.dat"),
        b"\x0a\x10\x0a\x02XX\x12\x0a\x08\x02\x12\x06x.test",
    )
    .unwrap();
    let (_, rules) = load(&mut profile(), &dir.0, true, None).await.unwrap();
    for (host, target) in [
        ("cdn.x.test", "first"),
        ("different.test", "second"),
        ("", "last"),
    ] {
        assert_eq!(
            rules.decide(&query(host, &[]), |_, _| false),
            Decision::Route(target)
        );
    }
}

#[tokio::test]
async fn file_refresh_and_cache_commit_are_separate_from_downloads() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let cache = cache::Cache::new(&dir.0).unwrap();
    let v1 = cache.stage("cache", b"one").unwrap();
    assert!(cache.read_cached("cache", 50).unwrap().is_none());
    v1.commit().unwrap();
    drop(cache.stage("cache", b"two").unwrap());
    assert_eq!(cache.read_cached("cache", 50).unwrap().unwrap().0, b"one");
    assert!(cache.read_cached("cache", 1).is_err());
    assert!(cache.read(Path::new("../outside"), 1).is_err());
    symlink(".seoto-providers", dir.0.join("link")).unwrap();
    assert!(cache.read(Path::new("link/cache"), 50).is_err());
    std::fs::write(dir.0.join("list.txt"), "x.test\n").unwrap();
    let profile = || {
        serde_json::from_value::<Profile>(json!({
        "rule-providers":{"local":{"type":"file","path":"./list.txt","format":"text","behavior":"domain","interval":120}},
        "rules":["RULE-SET,local,DIRECT"]
    })).unwrap()
    };
    let (catalog, rules) = load(&mut profile(), &dir.0, true, None).await.unwrap();
    assert!(catalog.next_refresh().is_some());
    assert_eq!(
        rules.decide(&query("x.test", &[]), |_, _| false),
        Decision::Route("DIRECT")
    );
    std::fs::write(dir.0.join("list.txt"), "y.test\n").unwrap();
    let (_, next) = load(&mut profile(), &dir.0, true, Some(("rules", "local")))
        .await
        .unwrap();
    assert_eq!(
        next.decide(&query("x.test", &[]), |_, _| false),
        Decision::Miss
    );
    assert_eq!(
        rules.decide(&query("x.test", &[]), |_, _| false),
        Decision::Route("DIRECT")
    );
}
