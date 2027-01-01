//! Index top-level protobuf spans once for the standard loader. The
//! memory-conservative path visits only as much of the file as needed.
use super::Fields;
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    ops::Range,
};

#[derive(Debug, Copy, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Loader {
    #[default]
    #[serde(alias = "memc")]
    MemConservative,
    Standard,
}

pub(super) struct Directory(Option<HashMap<String, Range<usize>>>);

fn walk<'a>(
    data: &'a [u8],
    mut visit: impl FnMut(&'a str, &'a [u8]) -> Result<bool>,
) -> Result<()> {
    let mut root = Fields(data);
    while let Some((tag, blob, _)) = root.next()? {
        if tag != 10 {
            continue;
        }
        let mut entry = Fields(blob);
        while let Some((tag, bytes, _)) = entry.next()? {
            if tag == 10 {
                let name = std::str::from_utf8(bytes)?;
                ensure!(!name.is_empty(), "missing geodata category name");
                if visit(name, blob)? {
                    return Ok(());
                }
                break;
            }
        }
    }
    Ok(())
}

impl Directory {
    pub(super) fn build(data: &[u8], loader: Loader) -> Result<Self> {
        if loader == Loader::MemConservative {
            return Ok(Self(None));
        }
        let mut indexed = HashMap::new();
        walk(data, |name, blob| {
            let at = blob.as_ptr() as usize - data.as_ptr() as usize;
            indexed
                .entry(name.to_ascii_uppercase())
                .or_insert(at..at + blob.len());
            Ok(false)
        })?;
        Ok(Self(Some(indexed)))
    }

    pub(super) fn select<'a>(
        &self,
        data: &'a [u8],
        mut wanted: BTreeSet<String>,
        mut visit: impl FnMut(String, &'a [u8]) -> Result<()>,
    ) -> Result<()> {
        if let Some(index) = &self.0 {
            for key in wanted {
                let Some(range) = index.get(&key) else {
                    bail!("missing geodata category")
                };
                visit(key, &data[range.clone()])?;
            }
        } else {
            walk(data, |name, blob| {
                let key = if name.bytes().any(|b| b.is_ascii_lowercase()) {
                    wanted.take(&name.to_ascii_uppercase())
                } else {
                    wanted.take(name)
                };
                if let Some(key) = key {
                    visit(key, blob)?;
                }
                Ok(wanted.is_empty())
            })?;
            ensure!(wanted.is_empty(), "missing geodata category");
        }
        Ok(())
    }
}
