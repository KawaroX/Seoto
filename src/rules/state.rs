//! Mutable dashboard counters are separate from immutable match indices.
//! Allocate a counter page on its first hit, never for provider entries.
use meow_common::EPOCH_RFC3339;
use serde::Serialize;
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const PAGE: usize = 32;

#[derive(Default)]
struct Hit {
    count: AtomicU64,
    last: AtomicU64,
}

type Page = OnceLock<Box<[Hit; PAGE]>>;

#[derive(Clone, Default)]
pub(crate) struct State {
    pub disabled: BTreeSet<u32>,
    pages: Arc<[Page]>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Extra {
    disabled: bool,
    hit_count: u64,
    hit_at: Cow<'static, str>,
    miss_count: u64,
    miss_at: &'static str,
}

impl State {
    pub fn new(count: usize) -> Self {
        Self {
            disabled: BTreeSet::new(),
            pages: (0..count.div_ceil(PAGE)).map(|_| Page::new()).collect(),
        }
    }

    fn get(&self, index: usize) -> Option<&Hit> {
        Some(&self.pages.get(index / PAGE)?.get()?[index % PAGE])
    }

    fn entry(&self, index: usize) -> Option<&Hit> {
        Some(&self.pages.get(index / PAGE)?.get_or_init(Box::default)[index % PAGE])
    }

    pub(super) fn record(&self, index: usize) {
        if let Some(hit) = self.entry(index) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            hit.last.store(now, Relaxed);
            hit.count.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn extra(&self, index: usize) -> Extra {
        let (hit_count, last) = self.get(index).map_or((0, 0), |hit| {
            (hit.count.load(Relaxed), hit.last.load(Relaxed))
        });
        let hit_at = if last == 0 {
            Cow::Borrowed(EPOCH_RFC3339)
        } else {
            OffsetDateTime::from_unix_timestamp(last as i64)
                .ok()
                .and_then(|t| t.format(&Rfc3339).ok())
                .map_or(Cow::Borrowed(EPOCH_RFC3339), Cow::Owned)
        };
        // Indexed rules do not run a linear scan. Do not count a skipped
        // predicate as a miss or perform extra DNS/process work for statistics.
        Extra {
            disabled: self.disabled.contains(&(index as u32)),
            hit_count,
            hit_at,
            miss_count: 0,
            miss_at: EPOCH_RFC3339,
        }
    }

    pub fn has_history(&self) -> bool {
        !self.disabled.is_empty() || self.pages.iter().any(|p| p.get().is_some())
    }

    /// The driver still owns the compressed source. Compare full lines on a
    /// profile change, including flags, so a switch cannot move to a different
    /// action or DNS policy. Pair duplicate rules in occurrence order.
    pub fn remap(&self, old: &[String], new: &[String]) -> Self {
        if old == new {
            return self.clone();
        }
        let mut out = Self::new(new.len());
        let mut heads = HashMap::with_capacity(old.len());
        let mut next = vec![usize::MAX; old.len()];
        for (i, line) in old.iter().enumerate().rev() {
            if let Some(following) = heads.insert(line.trim(), i) {
                next[i] = following;
            }
        }
        for (to, line) in new.iter().enumerate() {
            let Some(head) = heads.get_mut(line.trim()) else {
                continue;
            };
            let from = *head;
            if from == usize::MAX {
                continue;
            }
            *head = next[from];
            if self.disabled.contains(&(from as u32)) {
                out.disabled.insert(to as u32);
            }
            if let Some(hit) = self.get(from) {
                let count = hit.count.load(Relaxed);
                if count != 0
                    && let Some(target) = out.entry(to)
                {
                    target.last.store(hit.last.load(Relaxed), Relaxed);
                    target.count.store(count, Relaxed);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_counts_and_switches_follow_occurrences_across_reorder() {
        let old = ["MATCH,A", "MATCH,A", "MATCH,B", "MATCH,C"].map(String::from);
        let mut state = State::new(old.len());
        assert!(!state.has_history());
        state.record(0);
        state.record(3);
        state.disabled.insert(1);
        let new = ["MATCH,B", "MATCH,A", "MATCH,A", "MATCH,D", "MATCH,A"].map(String::from);
        let moved = state.remap(&old, &new);
        assert_eq!(moved.extra(1).hit_count, 1);
        assert_ne!(moved.extra(1).hit_at, EPOCH_RFC3339);
        assert_eq!(moved.extra(3).hit_count, 0);
        assert_eq!(moved.disabled, BTreeSet::from([2]));
        let same = moved.remap(&new, &new);
        same.record(1);
        assert_eq!(moved.extra(1).hit_count, 2);
    }
}
