//! A single country index for the router and DNS fallback. Read only the
//! selected CIDR lists from geoip.dat, then release the entire file mapping.
use super::{Fields, Loader, directory::Directory};
use crate::rules::{in_ranges, local_ip, merge_ranges};
use anyhow::{Context, Result, bail, ensure};
use ipnet::{Ipv4Net, Ipv6Net};
use maxminddb::{PathElement::Key, Reader};
use memmap2::Mmap;
use std::{
    collections::{BTreeSet, HashMap},
    fs::File,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
};

pub type Country = Arc<Database>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    dat: bool,
    file: (u64, u64, u64, i64, i64),
}

pub struct Database {
    id: Option<Identity>,
    source: Source,
}

enum Source {
    Local,
    Mmdb(Box<Reader<Mmap>>),
    Dat(HashMap<String, List>),
}

struct List {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
    reverse: bool,
}

impl List {
    fn contains(&self, ip: IpAddr) -> bool {
        let found = match ip {
            IpAddr::V4(ip) => in_ranges(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => in_ranges(&self.v6, u128::from(ip)),
        };
        found != self.reverse
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let mut reverse = false;
        let mut fields = Fields(bytes);
        while let Some((tag, body, n)) = fields.next()? {
            match tag {
                24 => reverse = n != 0,
                18 => {
                    let (mut ip, mut prefix) = (&[][..], 0u8);
                    let mut cidr = Fields(body);
                    while let Some((tag, bytes, n)) = cidr.next()? {
                        match tag {
                            10 => ip = bytes,
                            16 => prefix = n.try_into().context("invalid GeoIP prefix")?,
                            _ => {}
                        }
                    }
                    match ip.len() {
                        4 => {
                            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(ip)?);
                            let net = Ipv4Net::new(ip, prefix)?;
                            v4.push((net.network().into(), net.broadcast().into()));
                        }
                        16 => {
                            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(ip)?);
                            let net = Ipv6Net::new(ip, prefix)?;
                            v6.push((net.network().into(), net.broadcast().into()));
                        }
                        _ => bail!("invalid GeoIP address length"),
                    }
                }
                _ => {}
            }
        }
        ensure!(!v4.is_empty() || !v6.is_empty(), "empty GeoIP list");
        Ok(Self {
            v4: merge_ranges(v4),
            v6: merge_ranges(v6),
            reverse,
        })
    }
}

fn load(data: &[u8], wanted: BTreeSet<String>, loader: Loader) -> Result<HashMap<String, List>> {
    let mut lists = HashMap::with_capacity(wanted.len());
    Directory::build(data, loader)?.select(data, wanted, |code, blob| {
        lists.insert(code, List::parse(blob)?);
        Ok(())
    })?;
    Ok(lists)
}

impl Database {
    pub(crate) fn identity(&self) -> Option<Identity> {
        self.id
    }
}

pub fn country(
    root: &Path,
    dat: bool,
    loader: Loader,
    codes: BTreeSet<&str>,
) -> Result<Option<Country>> {
    if codes.is_empty() {
        return Ok(None);
    }
    let wanted: BTreeSet<_> = codes
        .into_iter()
        .filter(|c| !c.eq_ignore_ascii_case("LAN"))
        .map(|c| {
            if dat {
                c.strip_prefix('!').unwrap_or(c)
            } else {
                c
            }
        })
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if wanted.is_empty() {
        return Ok(Some(Arc::new(Database {
            id: None,
            source: Source::Local,
        })));
    }
    let name = if dat { "geoip.dat" } else { "Country.mmdb" };
    let file = File::open(root.join(name)).with_context(|| format!("cannot open {name}"))?;
    let m = file.metadata()?;
    ensure!(m.is_file() && m.len() > 0, "invalid country database");
    let id = Identity {
        dat,
        file: (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()),
    };
    // SAFETY: the operator replaces immutable databases using atomic rename.
    // Metadata and bytes come from the same descriptor, also during a reload.
    let scan = unsafe { Mmap::map(&file)? };
    let source = if dat {
        Source::Dat(load(&scan, wanted, loader).context("cannot read geoip.dat")?)
    } else {
        Source::Mmdb(Box::new(
            Reader::from_source(scan).context("cannot read Country.mmdb")?,
        ))
    };
    Ok(Some(Arc::new(Database {
        id: Some(id),
        source,
    })))
}

pub fn matches(db: &Database, ip: IpAddr, code: &str) -> bool {
    let ip = ip.to_canonical();
    match &db.source {
        Source::Local => local_ip(ip),
        Source::Dat(lists) => {
            let (name, negate) = code.strip_prefix('!').map_or((code, false), |s| (s, true));
            lists
                .get(name)
                .is_some_and(|list| list.contains(ip) != negate)
        }
        Source::Mmdb(reader) => reader
            .lookup(ip)
            .ok()
            .and_then(|record| {
                record
                    .decode_path::<&str>(&[Key("country"), Key("iso_code")])
                    .ok()
                    .flatten()
            })
            .is_some_and(|s| s.eq_ignore_ascii_case(code)),
    }
}

impl meow_dns::resolver::GeoIpFilter for Database {
    fn needs_fallback(&self, ip: IpAddr, code: &str) -> bool {
        !local_ip(ip) && (code == "LAN" || !matches(self, ip, code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_dns::resolver::GeoIpFilter;
    use std::fs;

    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() < 128);
        let mut result = vec![tag, bytes.len() as u8];
        result.extend(bytes);
        result
    }

    fn list(code: &str, nets: &[(&[u8], u8)], reverse: bool) -> Vec<u8> {
        let mut items = vec![24, u8::from(reverse)];
        for (ip, prefix) in nets {
            let mut cidr = Vec::new();
            if *prefix != 0 {
                cidr.extend([16, *prefix]);
                if *prefix >= 128 {
                    cidr.push(1);
                }
            }
            cidr.extend(field(10, ip));
            items.extend(field(18, &cidr));
        }
        // A valid protobuf can contain CIDRs before the name.
        items.extend(field(10, code.as_bytes()));
        field(10, &items)
    }

    #[test]
    fn dat_merges_adjacent_and_nested_ranges_and_preserves_address_families() {
        let mut data = list("unused", &[(&[1, 2, 3], 31)], false);
        data.extend(list(
            "xx",
            &[
                (&[203, 0, 113, 243], 25),
                (&[203, 0, 113, 33], 25),
                (&[203, 0, 113, 1], 32),
                (&[255; 16], 128),
                (&[255; 4], 32),
            ],
            false,
        ));
        data.extend(list("YY", &[(&[0; 4], 0)], true));
        let tables = load(
            &data,
            BTreeSet::from(["XX".into(), "YY".into()]),
            Loader::default(),
        )
        .unwrap();
        assert_eq!(tables.len(), 2);
        assert_eq!(tables["XX"].v4.len(), 2);
        for address in [
            "203.0.113.0",
            "203.0.113.255",
            "255.255.255.255",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(tables["XX"].contains(address.parse().unwrap()));
        }
        assert!(!tables["XX"].contains("203.0.114.0".parse().unwrap()));
        assert!(!tables["YY"].contains("1.2.3.4".parse().unwrap()));
        assert!(tables["YY"].contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn corrupt_or_absent_requested_list_is_not_a_silent_miss() {
        for bytes in [
            list("XX", &[(&[0; 4], 33)], false),
            list("XX", &[(&[0; 16], 129)], false),
            list("XX", &[(&[0; 3], 4)], false),
            list("XX", &[], true),
            list("ZZ", &[(&[0; 4], 0)], false),
            vec![10, 12, 12, 24],
            vec![10, 1, 0xff],
        ] {
            assert!(load(&bytes, BTreeSet::from(["XX".into()]), Loader::default()).is_err());
        }
    }

    #[test]
    fn immutable_dat_generations_share_lookup_semantics_with_dns() {
        let root = std::env::temp_dir().join(format!("seoto-dat-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        assert!(
            country(&root, true, Loader::default(), BTreeSet::new())
                .unwrap()
                .is_none()
        );
        let local = country(&root, true, Loader::default(), BTreeSet::from(["lan"]))
            .unwrap()
            .unwrap();
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "::",
            "::1",
            "ff02::1",
            "224.0.0.1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(!local.needs_fallback(ip.parse().unwrap(), "LAN"));
        }
        let path = root.join("geoip.dat");
        fs::write(&path, list("XX", &[(&[203, 0, 113, 0], 24)], false)).unwrap();
        let old = country(&root, true, Loader::default(), BTreeSet::from(["xx", "XX"]))
            .unwrap()
            .unwrap();
        let tmp = root.join("next");
        fs::write(&tmp, list("XX", &[(&[203, 0, 114, 0], 24)], false)).unwrap();
        fs::rename(&tmp, &path).unwrap();
        let new = country(&root, true, Loader::Standard, BTreeSet::from(["!XX"]))
            .unwrap()
            .unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
        assert!(old.identity() != new.identity());
        for ip in ["203.0.113.12", "::ffff:203.0.113.12"] {
            let ip = ip.parse().unwrap();
            assert!(matches(&old, ip, "XX"));
            assert!(!old.needs_fallback(ip, "XX"));
            assert!(new.needs_fallback(ip, "XX"));
            assert!(matches(&new, ip, "!XX"));
            assert!(!matches(&old, ip, "!XX"));
            assert!(!matches(&old, ip, "!UNKNOWN"));
        }
        assert!(!old.needs_fallback("192.168.0.1".parse().unwrap(), "XX"));
    }
}
