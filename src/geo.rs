//! GeoIP pages are shared between routing and DNS. GeoSite builds a compact
//! index over selected protobuf fields and verifies candidates against the file.
use anyhow::{Context, Result, bail, ensure};
use memmap2::{Mmap, MmapOptions};
use regex::RegexSet;
use std::hash::{BuildHasher, RandomState};
use std::{fs::File, path::Path, sync::Arc};

mod directory;
mod ip;
mod perfect;
pub(crate) mod update;
pub use directory::Loader;
pub use ip::{Country, country, matches};

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Matcher {
    #[serde(alias = "hybrid")]
    Mph,
    // mihomo selects the compact matcher for any other name.
    #[default]
    #[serde(other)]
    Succinct,
}

struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for i in 0..10 {
            let (&byte, rest) = self.0.split_first().context("short geodata integer")?;
            self.0 = rest;
            ensure!(i < 9 || byte <= 1, "geodata integer overflow");
            value |= u64::from(byte & 127) << (7 * i);
            if byte < 128 {
                return Ok(value);
            }
        }
        bail!("invalid geodata integer")
    }
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let (chunk, rest) = self
            .0
            .split_at_checked(size)
            .context("short geodata field")?;
        self.0 = rest;
        Ok(chunk)
    }
    fn next(&mut self) -> Result<Option<(u64, &'a [u8], u64)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let (bytes, n) = match tag & 7 {
            0 => (&[][..], self.varint()?),
            1 => (self.take(8)?, 0),
            2 => {
                let n = self.varint()?;
                (self.take(n.try_into()?)?, 0)
            }
            5 => (self.take(4)?, 0),
            _ => bail!("unsupported geodata wire type"),
        };
        Ok(Some((tag, bytes, n)))
    }
}

// Keep only the offset of the length-delimited field. The file already
// contains its length. Both the short and long encodings are checked by
// Fields while the index is built, using the same immutable file handle.
fn text_at(data: &[u8], at: u32) -> &[u8] {
    let field = &data[at as usize..];
    if field[0] == 18 && field[1] < 128 {
        return &field[2..2 + field[1] as usize];
    }
    Fields(field)
        .next()
        .expect("validated geodata field")
        .unwrap()
        .1
}

struct Term {
    hash: u32,
    at: u32,
}

// The top hash bits select a small bucket. Pack a second fingerprint
// into the unused bits of each relative offset. On a very large database
// there may be no spare bits: the byte comparison is always authoritative.
#[derive(Default)]
struct Index {
    starts: Box<[u32]>,
    perfect: Option<Box<perfect::Plan>>,
    words: Box<[u32]>,
    offset_mask: u32,
    shift: u32,
}

impl Index {
    fn compile(
        mut terms: Vec<Term>,
        scan: &[u8],
        base: u32,
        matcher: Matcher,
        state: &RandomState,
    ) -> Self {
        if terms.is_empty() {
            return Self::default();
        }
        terms.sort_unstable_by(|a, b| {
            a.hash
                .cmp(&b.hash)
                .then_with(|| text_at(scan, a.at).cmp(text_at(scan, b.at)))
        });
        terms.dedup_by(|a, b| a.hash == b.hash && text_at(scan, a.at) == text_at(scan, b.at));
        let max = terms.iter().map(|s| s.at - base).max().unwrap();
        let offset_mask = u32::MAX.checked_shr(max.leading_zeros()).unwrap_or(0);
        if matcher == Matcher::Mph
            && let Some((plan, words)) =
                perfect::Plan::build(&terms, scan, state, base, offset_mask)
        {
            return Self {
                perfect: Some(plan),
                words,
                offset_mask,
                ..Self::default()
            };
        }
        let buckets = terms.len().div_ceil(8).next_power_of_two();
        let shift = (buckets as u32 - 1).leading_zeros();
        let mut starts = Vec::with_capacity(buckets + 1);
        let mut words = Vec::with_capacity(terms.len());
        for Term { hash, at } in terms {
            let bucket = hash.checked_shr(shift).unwrap_or(0) as usize;
            if starts.len() <= bucket {
                starts.resize(bucket + 1, words.len() as u32);
            }
            let fingerprint = hash.rotate_right(shift) & !offset_mask;
            words.push(fingerprint | (at - base));
        }
        starts.resize(buckets + 1, words.len() as u32);
        Self {
            starts: starts.into_boxed_slice(),
            perfect: None,
            words: words.into_boxed_slice(),
            offset_mask,
            shift,
        }
    }

    fn contains(&self, data: &[u8], state: &RandomState, text: &[u8]) -> bool {
        if self.words.is_empty() {
            return false;
        }
        let hash = state.hash_one(text);
        if let Some(plan) = &self.perfect {
            let Some(slot) = plan.slot(hash) else {
                return false;
            };
            let word = self.words[slot];
            return (word ^ hash as u32) & !self.offset_mask == 0
                && text_at(data, word & self.offset_mask) == text;
        }
        let hash = hash as u32;
        let bucket = hash.checked_shr(self.shift).unwrap_or(0) as usize;
        let fingerprint = hash.rotate_right(self.shift) & !self.offset_mask;
        let start = self.starts[bucket] as usize;
        let end = self.starts[bucket + 1] as usize;
        self.words[start..end].iter().any(|&word| {
            word & !self.offset_mask == fingerprint
                && text_at(data, word & self.offset_mask) == text
        })
    }
}

// Match "any pattern" with one search. Splitting on the compilation limit
// keeps large lists valid whenever their individual regexes were valid.
fn compile_patterns(patterns: &[&str], out: &mut Vec<RegexSet>) -> Result<()> {
    if !patterns.is_empty() {
        match RegexSet::new(patterns) {
            Ok(set) => out.push(set),
            Err(regex::Error::CompiledTooBig(_)) if patterns.len() > 1 => {
                let (a, b) = patterns.split_at(patterns.len() / 2);
                compile_patterns(a, out)?;
                compile_patterns(b, out)?;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[derive(Default)]
struct Lists<'a> {
    exact: Vec<Term>,
    suffix: Vec<Term>,
    keywords: Vec<Box<[u8]>>,
    patterns: Vec<&'a str>,
    first: Option<u32>,
    end: usize,
    state: RandomState,
}

impl<'a> Lists<'a> {
    fn push(&mut self, data: &'a [u8], entry: &'a [u8]) -> Result<()> {
        let mut domain = Fields(entry);
        let (mut kind, mut text, mut at) = (0, &[][..], 0);
        while !domain.0.is_empty() {
            let start = domain.0.as_ptr() as usize - data.as_ptr() as usize;
            let (key, bytes, n) = domain.next()?.unwrap();
            match key {
                8 => kind = n,
                18 => {
                    text = bytes;
                    at = u32::try_from(start)?;
                }
                _ => {}
            }
        }
        ensure!(!text.is_empty(), "empty GeoSite value");
        match kind {
            0 => self.keywords.push(text.into()),
            1 => self.patterns.push(std::str::from_utf8(text)?),
            2 | 3 => {
                self.first = Some(self.first.map_or(at, |old| old.min(at)));
                self.end = self
                    .end
                    .max(text.as_ptr() as usize - data.as_ptr() as usize + text.len());
                let term = Term {
                    hash: self.state.hash_one(text) as u32,
                    at,
                };
                if kind == 2 {
                    self.suffix.push(term);
                } else {
                    self.exact.push(term);
                }
            }
            _ => bail!("unknown GeoSite rule type"),
        }
        Ok(())
    }

    fn finish(self, scan: &[u8], file: &File, matcher: Matcher) -> Result<meow_dns::DomainMatcher> {
        let mut patterns = Vec::new();
        compile_patterns(&self.patterns, &mut patterns)?;
        let base = self.first.unwrap_or(0);
        let exact = Index::compile(self.exact, scan, base, matcher, &self.state);
        let suffix = Index::compile(self.suffix, scan, base, matcher, &self.state);
        let keywords = self.keywords;
        let state = self.state;
        // The parser walks the whole directory, but the live matcher only
        // needs the portion containing indexable domain text. Map that
        // portion from the same open descriptor even across atomic updates.
        // Keyword-only and regex-only policies retain no file mapping.
        let source = if self.end > 0 {
            // SAFETY: geosite.dat must be replaced atomically, like Country.mmdb.
            Some(unsafe {
                MmapOptions::new()
                    .offset(base.into())
                    .len(self.end - base as usize)
                    .map(file)?
            })
        } else {
            None
        };
        Ok(Arc::new(move |host| {
            let lowered;
            let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
                lowered = host.to_ascii_lowercase();
                &lowered
            } else {
                host
            };
            if let Some(data) = &source {
                if exact.contains(data, &state, host.as_bytes()) {
                    return true;
                }
                let mut part = host;
                loop {
                    if suffix.contains(data, &state, part.as_bytes()) {
                        return true;
                    }
                    let Some((_, rest)) = part.split_once('.') else {
                        break;
                    };
                    part = rest;
                }
            }
            keywords
                .iter()
                .any(|p| host.as_bytes().windows(p.len()).any(|s| s == &**p))
                || patterns.iter().any(|p| p.is_match(host))
        }))
    }
}

pub struct Sites {
    file: File,
    scan: Mmap,
    matcher: Matcher,
    directory: directory::Directory,
    pub(crate) identity: FileIdentity,
}
pub(crate) type FileIdentity = (u64, u64, u64, i64, i64);

pub(crate) fn file_identity(m: &std::fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (
            m.creation_time(),
            m.last_write_time(),
            m.len(),
            i64::from(m.file_attributes()),
            0,
        )
    }
}

fn attribute(entry: &[u8], key: &str) -> Result<bool> {
    let mut domain = Fields(entry);
    while let Some((tag, bytes, _)) = domain.next()? {
        if tag != 26 {
            continue;
        }
        let mut attr = Fields(bytes);
        while let Some((tag, name, _)) = attr.next()? {
            if tag == 10 && name.eq_ignore_ascii_case(key.as_bytes()) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

impl Sites {
    #[cfg(test)]
    pub fn open(root: &Path) -> Result<Self> {
        Self::configured(root, Loader::default(), Matcher::default())
    }

    pub fn configured(root: &Path, loader: Loader, matcher: Matcher) -> Result<Self> {
        let file = File::open(root.join("geosite.dat")).context("cannot open geosite.dat")?;
        let m = file.metadata()?;
        ensure!(m.is_file() && m.len() > 0, "invalid geosite.dat");
        let identity = file_identity(&m);
        // SAFETY: reloads atomically replace the immutable file. All lookups
        // of this generation and the identity use the same open descriptor.
        let scan = unsafe { Mmap::map(&file)? };
        let directory = directory::Directory::build(&scan, loader)?;
        Ok(Self {
            file,
            scan,
            matcher,
            directory,
            identity,
        })
    }
    pub fn matcher(&self, name: &str) -> Result<meow_dns::DomainMatcher> {
        if name.contains(',') {
            let groups = name
                .split(',')
                .map(|s| self.matcher(s.trim()))
                .collect::<Result<Vec<_>>>()?;
            return Ok(Arc::new(move |host| groups.iter().any(|m| m(host))));
        }
        let mut parts = name.split('@').map(str::trim);
        let label = parts.next().unwrap_or_default();
        ensure!(!label.is_empty(), "empty geosite category");
        let attrs: Vec<_> = parts.filter(|s| !s.is_empty()).collect();
        let mut lists = Lists::default();
        let wanted = std::collections::BTreeSet::from([label.to_ascii_uppercase()]);
        self.directory.select(&self.scan, wanted, |_, blob| {
            let mut entries = Fields(blob);
            'domain: while let Some((key, bytes, _)) = entries.next()? {
                if key != 18 {
                    continue;
                }
                for attr in &attrs {
                    if !attribute(bytes, attr)? {
                        continue 'domain;
                    }
                }
                lists.push(&self.scan, bytes)?;
            }
            Ok(())
        })?;
        lists.finish(&self.scan, &self.file, self.matcher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn field(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        let mut n = value.len();
        while n >= 128 {
            bytes.push((n as u8 & 127) | 128);
            n >>= 7;
        }
        bytes.push(n as u8);
        bytes.extend(value);
        bytes
    }

    fn category(name: &str, entries: &[(u8, &str)]) -> Vec<u8> {
        let mut blob = field(10, name.as_bytes());
        for (kind, text) in entries {
            let mut item = field(18, text.as_bytes());
            // Protobuf allows the type to follow the text.
            item.extend([8, *kind]);
            blob.extend(field(18, &item));
        }
        field(10, &blob)
    }

    #[test]
    fn geo_index_checks_every_collision_and_deduplicates_equal_terms() {
        let state = RandomState::new();
        let absent = b"must-not-match.test".as_slice();
        let hash = state.hash_one(absent) as u32;
        let mut data = Vec::new();
        let mut terms = Vec::new();
        for name in ["alpha.test", "beta.test", "alpha.test"] {
            terms.push(Term {
                hash,
                at: data.len() as u32,
            });
            data.extend(field(18, name.as_bytes()));
        }
        let index = Index::compile(terms, &data, 0, Matcher::Succinct, &state);
        assert_eq!(index.words.len(), 2);
        assert!(!index.contains(&data, &state, absent));
    }

    #[test]
    fn geo_index_matches_sparse_buckets_and_long_fields() {
        let state = RandomState::new();
        let mut data = vec![0; 79];
        let base = data.len() as u32;
        let mut terms = Vec::new();
        let names: Vec<_> = (0..4097)
            .map(|i| format!("host-{i}.{}.test", "x".repeat(i % 190)))
            .collect();
        for name in &names {
            let at = data.len() as u32;
            terms.push(Term {
                hash: state.hash_one(name.as_bytes()) as u32,
                at,
            });
            data.extend(field(18, name.as_bytes()));
        }
        let index = Index::compile(terms, &data, base, Matcher::Succinct, &state);
        let active = &data[base as usize..];
        assert!(4 * (index.words.len() + index.starts.len()) < 6 * names.len());
        for name in &names {
            assert!(index.contains(active, &state, name.as_bytes()));
            assert!(!index.contains(active, &state, format!("x.{name}").as_bytes()));
        }
    }

    #[test]
    fn matcher_normalizes_mihomo_aliases_and_defaults() {
        for (name, expected) in [
            ("mph", Matcher::Mph),
            ("hybrid", Matcher::Mph),
            ("succinct", Matcher::Succinct),
            ("MPH", Matcher::Succinct),
            ("unknown", Matcher::Succinct),
        ] {
            assert_eq!(serde_saphyr::from_str::<Matcher>(name).unwrap(), expected);
            assert_eq!(
                serde_json::from_value::<Matcher>(name.into()).unwrap(),
                expected
            );
        }
        assert_eq!(
            serde_json::to_value(Matcher::default()).unwrap(),
            "succinct"
        );
        assert_eq!(serde_json::to_value(Matcher::Mph).unwrap(), "mph");
    }

    #[test]
    fn perfect_slots_are_dense_and_compare_original_text() {
        let state = RandomState::new();
        for count in [1, 2, 31, 32, 33, 64, 257, 16_385] {
            let base = 51;
            let mut scan = vec![0; base];
            let mut terms = Vec::new();
            for i in (0..count).chain(0..count.min(64)) {
                let value = format!("host-{i}.example.test");
                terms.push(Term {
                    at: scan.len() as u32,
                    hash: state.hash_one(value.as_bytes()) as u32,
                });
                scan.extend(field(18, value.as_bytes()));
            }
            let index = Index::compile(terms, &scan, base as u32, Matcher::Mph, &state);
            let plan = index.perfect.as_ref().expect("mph build");
            assert_eq!(index.words.len(), count);
            let mut seen = vec![false; count];
            for i in 0..count {
                let name = format!("host-{i}.example.test");
                let slot = plan.slot(state.hash_one(name.as_bytes())).unwrap();
                assert!(!std::mem::replace(&mut seen[slot], true));
                assert!(index.contains(&scan[base..], &state, name.as_bytes()));
                assert!(!index.contains(&scan[base..], &state, format!("sub.{name}").as_bytes()));
            }
            assert!(seen.into_iter().all(|hit| hit));
        }
    }

    #[test]
    fn inseparable_keys_terminate_perfect_hash_construction() {
        let scan = field(18, b"same.test");
        let repeated = [Term { hash: 0, at: 0 }, Term { hash: 0, at: 0 }];
        assert!(perfect::Plan::build(&repeated, &scan, &RandomState::new(), 0, 0).is_none());
    }

    #[test]
    fn loader_alias_and_attribute_intersection_share_the_compiled_matcher() {
        assert_eq!(
            serde_saphyr::from_str::<Loader>("memc").unwrap(),
            Loader::MemConservative
        );
        let dir = std::env::temp_dir().join(format!("seoto-attrs-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("geosite.dat");
        let mut list = field(10, b"region");
        for (domain, keys) in [
            ("one.test", &["RED", "blue"][..]),
            ("two.test", &["red"][..]),
            ("three.test", &[][..]),
        ] {
            let mut item = field(18, domain.as_bytes());
            for key in keys {
                let mut attr = field(10, key.as_bytes());
                // Attribute membership is based on the key, even for false.
                attr.extend([16, 0]);
                item.extend(field(26, &attr));
            }
            item.extend([8, 2]);
            list.extend(field(18, &item));
        }
        fs::write(&path, field(10, &list)).unwrap();
        for (loader, matcher) in [
            (Loader::Standard, Matcher::Succinct),
            (Loader::MemConservative, Matcher::Succinct),
            (Loader::Standard, Matcher::Mph),
            (Loader::MemConservative, Matcher::Mph),
        ] {
            let mut sites = crate::rules::SiteIndex::configured(&dir, loader, matcher);
            let first = sites.matcher("region@red@BLUE").unwrap();
            assert!(Arc::ptr_eq(
                &first,
                &sites.matcher("REGION@red@blue").unwrap()
            ));
            assert!(first("sub.one.test"));
            assert!(!first("two.test"));
            assert!(sites.matcher("region@RED").unwrap()("two.test"));
            assert!(!sites.matcher("region@missing").unwrap()("one.test"));
            assert!(sites.matcher("region@").unwrap()("three.test"));
            assert!(sites.matcher("unknown").is_err());
        }
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn reload_reuses_only_live_matchers_from_the_same_immutable_file() {
        use crate::rules::SiteIndex;
        let dir = std::env::temp_dir().join(format!("seoto-georeuse-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("geosite.dat");
        let mut bytes = category("one", &[(2, "old.test")]);
        bytes.extend(category("two", &[(2, "other.test")]));
        fs::write(&path, bytes).unwrap();

        let mut first = SiteIndex::new(&dir);
        let original = first.matcher("one").unwrap();
        let unused = first.matcher("two").unwrap();
        let weak = Arc::downgrade(&unused);
        let cache = first.into_cache().unwrap();
        drop(unused);
        assert!(weak.upgrade().is_none());

        let mut reload = SiteIndex::new(&dir).reuse(Some(&cache));
        let same = reload.matcher("ONE").unwrap();
        assert!(Arc::ptr_eq(&same, &original));
        assert!(reload.matcher("two").unwrap()("sub.other.test"));
        for (loader, matcher) in [
            (Loader::Standard, Matcher::Succinct),
            (Loader::MemConservative, Matcher::Mph),
        ] {
            let mut changed = SiteIndex::configured(&dir, loader, matcher).reuse(Some(&cache));
            let other = changed.matcher("one").unwrap();
            assert!(!Arc::ptr_eq(&other, &original));
            assert!(other("old.test"));
        }
        let replacement = dir.join("replace.dat");
        fs::write(&replacement, category("one", &[(2, "new.test")])).unwrap();
        fs::rename(replacement, &path).unwrap();
        let mut changed = SiteIndex::new(&dir).reuse(Some(&cache));
        let new = changed.matcher("one").unwrap();
        assert!(new("new.test") && !new("old.test"));
        assert!(changed.matcher("two").is_err());
        assert!(original("old.test") && !original("new.test"));
        fs::remove_file(&path).unwrap();
        assert!(
            SiteIndex::new(&dir)
                .reuse(Some(&cache))
                .matcher("one")
                .is_err()
        );
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn matcher_keeps_selected_file_generation_and_all_rule_kinds() {
        let dir = std::env::temp_dir().join(format!("seoto-geo-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("geosite.dat");
        let replacement = dir.join("next.dat");
        let mut data = category("one", &[(3, "exact.test"), (2, "suffix.test")]);
        data.extend(field(26, b"future metadata"));
        data.extend(category("unused", &[(2, "skip.test")]));
        data.extend(category(
            "two",
            &[
                (0, "middle"),
                (1, r"^item[0-9]+\.test$"),
                (1, r"^extra\.test$"),
            ],
        ));
        fs::write(&path, data).unwrap();
        let old = Sites::open(&dir).unwrap();
        fs::write(&replacement, category("one", &[(2, "new.test")])).unwrap();
        fs::rename(&replacement, &path).unwrap();
        let matcher = old.matcher("ONE, two").unwrap();
        let patterns = old.matcher("two").unwrap();
        assert!(old.matcher("missing").is_err());
        drop(old);
        let new = Sites::open(&dir).unwrap().matcher("one").unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        for s in [
            "EXACT.test",
            "SuFFix.test",
            "a.suffix.test",
            "a-middle-b.test",
            "item43.test",
            "extra.test",
        ] {
            assert!(matcher(s));
        }
        for s in [
            "a.exact.test",
            "badsuffix.test",
            "skip.test",
            "new.test",
            "item.test",
        ] {
            assert!(!matcher(s));
        }
        assert!(patterns("item123.test"));
        assert!(!patterns("exact.test"));
        assert!(!new("exact.test"));
        assert!(new("new.test"));
    }
}
