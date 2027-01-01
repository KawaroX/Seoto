//! A minimal perfect hash for immutable GeoSite categories. Each level
//! resolves the keys landing alone in a bit position. A prefix count and
//! popcount give that bit a dense slot. Only collisions enter the next level.
//! A lookup of an unknown key can still land in an occupied slot, so the
//! caller always compares the original bytes before accepting a match.
use super::{Term, text_at};
use std::hash::{BuildHasher, RandomState};

pub(super) struct Plan {
    ends: Box<[u32]>,
    bits: Box<[u64]>,
    ranks: Box<[u32]>,
}

// Reuse the process-keyed hash of the text across all levels. Partition
// the high part into words and use six low bits for the bit in each word.
#[inline]
fn position(hash: u64, level: usize, start: usize, end: usize) -> (usize, u64) {
    let x = hash.wrapping_add((level as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    let x = x ^ (x >> 31);
    let word = ((x >> 32) * (end - start) as u64) >> 32;
    (start + word as usize, 1 << (x & 63))
}

impl Plan {
    pub(super) fn build(
        terms: &[Term],
        data: &[u8],
        state: &RandomState,
        base: u32,
        mask: u32,
    ) -> Option<(Box<Self>, Box<[u32]>)> {
        let mut pending: Vec<u32> = terms.iter().map(|t| t.at).collect();
        let mut words = vec![0; terms.len()];
        let mut bits = Vec::<u64>::new();
        let mut ranks = Vec::new();
        let mut ends = Vec::new();
        let mut count = 0_u32;
        let mut collisions = Vec::<u64>::new();
        // A full 64-bit collision cannot be separated by more levels.
        // Bound both work and scratch storage; the verified bucket index
        // remains available for pathological input.
        for level in 0..32 {
            if pending.is_empty() {
                break;
            }
            let start = bits.len();
            let len = pending.len().div_ceil(32);
            let end = start + len;
            if end > terms.len().div_ceil(8) + 32 {
                return None;
            }
            bits.resize(end, 0);
            collisions.clear();
            collisions.resize(len, 0);
            for &at in &pending {
                let hash = state.hash_one(text_at(data, at));
                let (i, bit) = position(hash, level, start, end);
                collisions[i - start] |= bits[i] & bit;
                bits[i] |= bit;
            }
            for (word, duplicate) in bits[start..].iter_mut().zip(&collisions) {
                *word &= !duplicate;
                ranks.push(count);
                count += word.count_ones();
            }
            ends.push(u32::try_from(end).ok()?);
            pending.retain(|&at| {
                let hash = state.hash_one(text_at(data, at));
                let (i, bit) = position(hash, level, start, end);
                if bits[i] & bit == 0 {
                    return true;
                }
                let slot = ranks[i] + (bits[i] & (bit - 1)).count_ones();
                words[slot as usize] = (hash as u32 & !mask) | (at - base);
                false
            });
        }
        if count as usize != terms.len() {
            return None;
        }
        let plan = Self {
            bits: bits.into_boxed_slice(),
            ranks: ranks.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        };
        Some((Box::new(plan), words.into_boxed_slice()))
    }

    #[inline]
    pub(super) fn slot(&self, hash: u64) -> Option<usize> {
        let mut start = 0;
        for (level, &end) in self.ends.iter().enumerate() {
            let (i, bit) = position(hash, level, start, end as usize);
            let word = self.bits[i];
            if word & bit != 0 {
                return Some((self.ranks[i] + (word & (bit - 1)).count_ones()) as usize);
            }
            start = end as usize;
        }
        None
    }
}
