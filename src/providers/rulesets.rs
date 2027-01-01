//! Rule providers use one immutable matcher per provider, shared by every
//! RULE-SET reference. Interval lists do not expand arbitrary ranges to CIDRs.
use super::{Spec, source::Payload};
use crate::rules::{RuleSet, Rules, SetData, SiteIndex};
use anyhow::{Context, Result, anyhow, bail, ensure};
use ipnet::IpNet;
use meow_trie::DomainTrie;
use serde::Deserialize;
use std::{
    io::Read,
    net::{IpAddr, Ipv6Addr},
};

const MAX_ITEMS: usize = 4_194_304;
const MAX_EXPANSION: usize = 128 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(untagged)]
enum Document {
    Payload { payload: Vec<String> },
    List(Vec<String>),
}

pub(super) fn parse(
    spec: &Spec,
    input: Payload,
    sites: &mut SiteIndex<'_>,
) -> Result<(&'static str, &'static str, RuleSet)> {
    let behavior = match spec.behavior.as_deref() {
        Some("domain") => "Domain",
        Some("ipcidr" | "ip-cidr") => "IPCIDR",
        Some("classical") => "Classical",
        _ => bail!("invalid rule provider behavior"),
    };
    let format = match spec.format.as_deref().unwrap_or("yaml") {
        "text" => "TextRule",
        "yaml" | "yml" => "YamlRule",
        "mrs" => "MrsRule",
        _ => bail!("invalid rule provider format"),
    };
    let set = match input {
        Payload::Inline(values) => {
            ensure!(
                values.iter().all(serde_json::Value::is_string),
                "non-string inline rule"
            );
            compile_lines(
                sites,
                behavior,
                values.iter().filter_map(serde_json::Value::as_str),
            )?
        }
        Payload::Bytes(bytes) if format == "MrsRule" => mrs(&bytes, behavior)?,
        Payload::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .context("rule provider is not UTF-8")?
                .trim_start_matches('\u{feff}');
            if format == "TextRule" {
                // Borrow line slices directly from the response. A large text
                // subscription never needs a second, per-line allocation.
                compile_lines(
                    sites,
                    behavior,
                    text.lines()
                        .map(str::trim)
                        .filter(|s| !s.starts_with('#') && !s.starts_with("//")),
                )?
            } else {
                let lines = match serde_saphyr::from_str::<Document>(text)
                    .map_err(|_| anyhow!("invalid rule provider YAML"))?
                {
                    Document::Payload { payload } => payload,
                    Document::List(v) => v,
                };
                drop(bytes);
                compile_lines(sites, behavior, lines.iter().map(String::as_str))?
            }
        }
    };
    Ok((behavior, format, set))
}

fn compile_lines<'a>(
    sites: &mut SiteIndex<'_>,
    behavior: &str,
    lines: impl Iterator<Item = &'a str>,
) -> Result<RuleSet> {
    let mut len = 0;
    let lines = lines
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(MAX_ITEMS + 1)
        .inspect(|_| len += 1);
    let data = match behavior {
        "Domain" => {
            let mut trie = DomainTrie::new();
            for line in lines {
                add_domain(&mut trie, line)?;
            }
            trie.seal();
            SetData::Domains(Box::new(trie))
        }
        "IPCIDR" => {
            let mut table = IpTable::default();
            for text in lines {
                let net = text
                    .parse::<IpNet>()
                    .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| anyhow!("invalid rule provider CIDR"))?;
                match net {
                    IpNet::V4(v) => table.v4.push((v.network().into(), v.broadcast().into())),
                    IpNet::V6(v) => table.v6.push((v.network().into(), v.broadcast().into())),
                }
            }
            table.finish()
        }
        _ => SetData::Classical(Box::new(
            Rules::classical(lines, sites).map_err(anyhow::Error::msg)?,
        )),
    };
    ensure!(
        (1..=MAX_ITEMS).contains(&len),
        "invalid provider rule count"
    );
    Ok(RuleSet { len, data })
}

fn add_domain(trie: &mut DomainTrie<()>, s: &str) -> Result<()> {
    ensure!(
        s.len() <= 256
            && !s.contains("..")
            && !s.contains([',', '/', ' ', '\t', '\n', '\r'])
            && s.split('.').count() <= 129
            && trie.insert(s, ()),
        "invalid domain pattern"
    );
    Ok(())
}

#[derive(Default)]
struct IpTable {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpTable {
    fn finish(self) -> SetData {
        SetData::Ips {
            v4: crate::rules::merge_ranges(self.v4),
            v6: crate::rules::merge_ranges(self.v6),
        }
    }
}

// Mihomo MRS v1 is one zstd frame. Lengths, the decoder's window and
// reconstructed output are checked separately before allocating.
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (data, tail) = self.0.split_at_checked(n).context("truncated MRS")?;
        self.0 = tail;
        Ok(data)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn count(&mut self) -> Result<usize> {
        let value = i64::from_be_bytes(self.take(8)?.try_into()?);
        Ok(usize::try_from(value).context("invalid MRS length")?)
    }
    fn bits(&mut self) -> Result<Bits<'a>> {
        let n = self
            .count()?
            .checked_mul(8)
            .context("oversized MRS bitmap")?;
        Ok(Bits(self.take(n)?))
    }
    fn address(&mut self) -> Result<Ipv6Addr> {
        Ok(Ipv6Addr::from(<[u8; 16]>::try_from(self.take(16)?)?))
    }
}

struct Bits<'a>(&'a [u8]);
impl Bits<'_> {
    fn word(&self, index: usize) -> u64 {
        u64::from_be_bytes(self.0[index * 8..index * 8 + 8].try_into().unwrap())
    }
    fn get(&self, bit: usize) -> bool {
        bit / 8 < self.0.len() && (self.word(bit / 64) & (1u64 << (bit % 64))) != 0
    }
}

fn mrs(data: &[u8], behavior: &str) -> Result<RuleSet> {
    let mut frame = zstd::stream::Decoder::new(data).context("invalid MRS compression")?;
    frame.window_log_max(27)?;
    let mut raw = Vec::new();
    frame.take(MAX_EXPANSION as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() <= MAX_EXPANSION, "MRS expansion too large");
    let mut r = Reader(&raw);
    ensure!(r.take(4)? == b"MRS\x01", "invalid MRS header");
    let id = r.byte()?;
    ensure!(
        matches!((id, behavior), (0, "Domain") | (1, "IPCIDR")),
        "MRS behavior mismatch"
    );
    let len = r.count()?;
    ensure!((1..=MAX_ITEMS).contains(&len), "invalid MRS item count");
    let reserved = r.count()?;
    r.take(reserved)?;
    ensure!(r.byte()? == 1, "unsupported MRS version");
    let data = if id == 1 {
        let n = r.count()?;
        ensure!(
            (1..=MAX_ITEMS).contains(&n) && r.0.len() == n * 32,
            "invalid MRS ranges"
        );
        let mut table = IpTable::default();
        for _ in 0..n {
            let a = r.address()?;
            let b = r.address()?;
            ensure!(a <= b, "invalid MRS IP range");
            match (a.to_ipv4_mapped(), b.to_ipv4_mapped()) {
                (Some(a), Some(b)) => table.v4.push((a.into(), b.into())),
                (None, None) => table.v6.push((a.into(), b.into())),
                _ => bail!("mixed MRS IP range"),
            }
        }
        table.finish()
    } else {
        let leaves = r.bits()?;
        let nodes = r.bits()?;
        let n = r.count()?;
        let labels = r.take(n)?;
        ensure!(
            !labels.is_empty() && r.0.is_empty(),
            "invalid MRS label count"
        );
        SetData::Domains(Box::new(domains(leaves, nodes, labels)?))
    };
    Ok(RuleSet { len, data })
}

fn domains(leaves: Bits<'_>, nodes: Bits<'_>, labels: &[u8]) -> Result<DomainTrie<()>> {
    // LOUDS encodes each node as a sequence of zero bits (edges) followed
    // by one terminator. A rank index per 64-bit word avoids keeping node
    // offsets or individual strings for every byte of the provider.
    let mut ranks = Vec::with_capacity(nodes.0.len() / 8 + 1);
    ranks.push(0u32);
    for i in 0..nodes.0.len() / 8 {
        ranks.push(ranks[i] + nodes.word(i).count_ones());
    }
    ensure!(
        ranks.last().copied().unwrap_or(0) as usize == labels.len() + 1,
        "invalid MRS tree size"
    );
    let after_node = |id: usize| -> Result<usize> {
        let i = ranks.partition_point(|&count| count as usize <= id) - 1;
        ensure!(i + 1 < ranks.len(), "invalid MRS child");
        let mut word = nodes.word(i);
        for _ in ranks[i] as usize..id {
            word &= word - 1;
        }
        Ok(i * 64 + word.trailing_zeros() as usize + 1)
    };
    let mut trie = DomainTrie::new();
    let mut path = Vec::new();
    let mut stack = vec![(0usize, 0usize)];
    let mut output = String::new();
    let mut bytes = 0usize;
    let mut count = 0usize;
    while let Some((parent, offset)) = stack.last_mut() {
        ensure!(*offset / 8 < nodes.0.len(), "truncated MRS tree");
        if nodes.get(*offset) {
            stack.pop();
            path.pop();
            continue;
        }
        let edge = offset.checked_sub(*parent).context("invalid MRS edge")?;
        let child = edge + 1;
        ensure!(child > *parent && path.len() < 256, "invalid MRS depth");
        path.push(*labels.get(edge).context("invalid MRS label")?);
        *offset += 1;
        if leaves.get(child) {
            count += 1;
            bytes += path.len();
            ensure!(
                count <= MAX_ITEMS && bytes <= MAX_EXPANSION,
                "MRS domain expansion too large"
            );
            let stored = path.strip_suffix(b"+").unwrap_or(&path);
            output.clear();
            output.extend(std::str::from_utf8(stored)?.chars().rev());
            add_domain(&mut trie, &output)?;
        }
        stack.push((child, after_node(child - 1)?));
    }
    ensure!(count > 0, "empty MRS domain tree");
    trie.seal();
    Ok(trie)
}
