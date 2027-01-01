//! Per-connection TUIC v5 UDP reassembly. Each relay mode has its own table.

use meow_proxy::tuic::proto::{PacketFragment, Target};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(10);
const MAX_DATAGRAM: usize = u16::MAX as usize;
const MAX_PENDING: usize = 1024;
const MAX_BYTES: usize = 4 * 1024 * 1024;
// Empty and very short fragments must also have a bounded metadata cost.
const MAX_PARTS: usize = 16 * 1024;
const HALF_ID_SPACE: u64 = 1 << 15;

type Key = (u16, u16);

struct Pending {
    since: Instant,
    serial: u64,
    total: u8,
    target: Option<Target>,
    bytes: usize,
    // Sorted by fragment ID. A single announcement of 255 fragments reserves
    // space only for the data actually received.
    parts: Vec<(u8, Box<[u8]>)>,
}

#[derive(Default)]
pub(super) struct Fragments {
    pending: BTreeMap<Key, Pending>,
    by_age: BTreeSet<(Instant, Key)>,
    bytes: usize,
    parts: usize,
    serial: u64,
}

impl Fragments {
    fn take(&mut self, key: Key) -> Option<Pending> {
        let packet = self.pending.remove(&key)?;
        self.by_age.remove(&(packet.since, key));
        self.bytes -= packet.bytes;
        self.parts -= packet.parts.len();
        Some(packet)
    }

    pub(super) fn dissociate(&mut self, id: u16) {
        while let Some((&key, _)) = self.pending.range((id, 0)..=(id, u16::MAX)).next() {
            self.take(key);
        }
    }

    pub(super) fn push(
        &mut self,
        f: PacketFragment<'_>,
        now: Instant,
    ) -> Option<(Target, Vec<u8>)> {
        while let Some(&(since, key)) = self.by_age.first() {
            if now.saturating_duration_since(since) < LIFETIME {
                break;
            }
            self.take(key);
        }
        let len = f.payload.len();
        if f.frag_id >= f.frag_total || (f.frag_id == 0 && f.target.is_none()) || len > MAX_DATAGRAM
        {
            return None;
        }
        let key = (f.session_id, f.packet_id);
        if f.frag_total == 1 {
            self.serial = self.serial.wrapping_add(1);
            if !self.pending.is_empty() {
                self.take(key);
            }
            return Some((f.target?, f.payload.to_vec()));
        }

        let mut position = None;
        if let Some(packet) = self.pending.get(&key) {
            let slot = packet.parts.binary_search_by_key(&f.frag_id, |part| part.0);
            // A busy peer can reuse a 16-bit packet ID before expiry. Restart
            // on contradictory evidence or an old generation, even if the
            // incoming ID happens to occupy a previously missing slot.
            if self.serial.wrapping_sub(packet.serial) >= HALF_ID_SPACE
                || packet.total != f.frag_total
                || matches!((&packet.target, &f.target), (Some(a), Some(b)) if a != b)
                || matches!(slot, Ok(i) if packet.parts[i].1.as_ref() != f.payload)
            {
                self.take(key);
            } else {
                // Identical duplicates neither consume budget nor extend expiry.
                position = Some(slot.err()?);
            }
        }

        let Some(position) = position else {
            if self.pending.len() >= MAX_PENDING
                || self.parts >= MAX_PARTS
                || self.bytes + len > MAX_BYTES
            {
                return None;
            }
            self.serial = self.serial.wrapping_add(1);
            self.by_age.insert((now, key));
            self.bytes += len;
            self.parts += 1;
            self.pending.insert(
                key,
                Pending {
                    since: now,
                    serial: self.serial,
                    total: f.frag_total,
                    target: f.target,
                    bytes: len,
                    parts: vec![(f.frag_id, f.payload.into())],
                },
            );
            return None;
        };

        let packet = self.pending.get_mut(&key)?;
        let size = packet.bytes + len;
        if size > MAX_DATAGRAM {
            self.take(key);
            return None;
        }
        if packet.target.is_none() {
            packet.target = f.target;
        }
        if packet.parts.len() + 1 == usize::from(packet.total) {
            // Copy the completing fragment straight from the decoder's buffer.
            let packet = self.take(key)?;
            let mut data = Vec::with_capacity(size);
            let (before, after) = packet.parts.split_at(position);
            for (_, part) in before {
                data.extend_from_slice(part);
            }
            data.extend_from_slice(f.payload);
            for (_, part) in after {
                data.extend_from_slice(part);
            }
            return Some((packet.target?, data));
        }
        if self.parts >= MAX_PARTS || self.bytes + len > MAX_BYTES {
            self.take(key);
            return None;
        }
        packet.parts.insert(position, (f.frag_id, f.payload.into()));
        packet.bytes = size;
        self.bytes += len;
        self.parts += 1;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_proxy::tuic::proto::decode_packet;

    fn addr() -> Target {
        Target::Ip("192.0.2.1:53".parse().unwrap())
    }

    fn fragment(
        session_id: u16,
        packet_id: u16,
        frag_total: u8,
        frag_id: u8,
        payload: &[u8],
    ) -> PacketFragment<'_> {
        PacketFragment {
            session_id,
            packet_id,
            frag_total,
            frag_id,
            target: (frag_id == 0).then(addr),
            payload,
        }
    }

    fn empty(table: &Fragments) {
        assert!(table.pending.is_empty() && table.by_age.is_empty());
        assert_eq!((table.bytes, table.parts), (0, 0));
    }

    #[test]
    fn empty_datagrams_and_unfragmented_id_reuse() {
        let mut table = Fragments::default();
        let t = Instant::now();
        let wire = [5, 2, 0, 1, 0, 7, 1, 0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
        let last = [5, 2, 0, 1, 0, 7, 2, 1, 0, 0, 255];
        assert!(table.push(fragment(1, 7, 2, 0, b"old"), t).is_none());
        assert_eq!(
            table.push(decode_packet(&wire).unwrap(), t),
            Some((addr(), vec![]))
        );
        empty(&table);
        assert!(table.push(decode_packet(&last).unwrap(), t).is_none());
        assert_eq!(
            table.push(fragment(1, 7, 2, 0, b""), t),
            Some((addr(), vec![]))
        );
        empty(&table);
    }

    #[test]
    fn interleaved_ids_duplicate_and_middle_fragment_finishing_last() {
        let mut table = Fragments::default();
        let t = Instant::now();
        for _ in 0..2 {
            assert!(table.push(fragment(1, 8, 3, 2, b"c"), t).is_none());
        }
        assert_eq!((table.bytes, table.parts), (1, 1));
        assert!(table.push(fragment(1, 9, 2, 1, b"y"), t).is_none());
        assert!(table.push(fragment(2, 8, 2, 0, b"x"), t).is_none());
        assert!(table.push(fragment(1, 8, 3, 0, b"a"), t).is_none());
        assert_eq!(
            table.push(fragment(1, 8, 3, 1, b"b"), t),
            Some((addr(), b"abc".to_vec()))
        );
        assert_eq!(
            table.push(fragment(2, 8, 2, 1, b""), t),
            Some((addr(), b"x".to_vec()))
        );
        assert_eq!(
            table.push(fragment(1, 9, 2, 0, b"z"), t),
            Some((addr(), b"zy".to_vec()))
        );
        empty(&table);
    }

    #[test]
    fn count_payload_and_target_conflicts_discard_old_parts() {
        let mut table = Fragments::default();
        let t = Instant::now();
        for (total, id, bytes) in [
            (2, 0, &b"old"[..]),
            (3, 1, b"a"),
            (3, 2, b"b"),
            (3, 1, b"new"),
        ] {
            assert!(table.push(fragment(1, 7, total, id, bytes), t).is_none());
        }
        assert_eq!((table.bytes, table.parts), (3, 1));
        assert!(table.push(fragment(1, 7, 3, 0, b"1"), t).is_none());
        let target = Target::Domain("other.test".into(), 123);
        let mut first = fragment(1, 7, 3, 0, b"1");
        first.target = Some(target.clone());
        assert!(table.push(first, t).is_none());
        assert!(table.push(fragment(1, 7, 3, 2, b"3"), t).is_none());
        assert_eq!(
            table.push(fragment(1, 7, 3, 1, b"2"), t),
            Some((target, b"123".to_vec()))
        );
        empty(&table);
    }

    #[test]
    fn duplicate_does_not_extend_lifetime_and_old_packet_ids_do_not_mix() {
        let mut table = Fragments::default();
        let t = Instant::now();
        for now in [t, t + LIFETIME - Duration::from_millis(1)] {
            assert!(table.push(fragment(1, 3, 2, 0, b"old"), now).is_none());
        }
        let now = t + LIFETIME;
        assert!(table.push(fragment(1, 3, 2, 1, b"x"), now).is_none());
        table.serial = table.serial.wrapping_add(HALF_ID_SPACE);
        assert!(table.push(fragment(1, 3, 2, 0, b"new"), now).is_none());
        assert_eq!(
            table.push(fragment(1, 3, 2, 1, b"y"), now),
            Some((addr(), b"newy".to_vec()))
        );
        empty(&table);
    }

    #[test]
    fn dissociation_only_forgets_one_session() {
        let mut table = Fragments::default();
        let t = Instant::now();
        for (s, p) in [(0, 0), (0, u16::MAX), (u16::MAX, 0)] {
            assert!(table.push(fragment(s, p, 2, 1, b"a"), t).is_none());
        }
        table.dissociate(0);
        assert_eq!((table.bytes, table.parts, table.by_age.len()), (1, 1, 1));
        assert!(table.push(fragment(0, 0, 2, 0, b"b"), t).is_none());
        assert_eq!(
            table.push(fragment(u16::MAX, 0, 2, 0, b"c"), t),
            Some((addr(), b"ca".to_vec()))
        );
        table.dissociate(0);
        empty(&table);
    }

    #[test]
    fn maximum_fragment_count_and_payload_size() {
        let mut table = Fragments::default();
        let t = Instant::now();
        let part = [7; 257];
        for id in (1..255).rev() {
            assert!(table.push(fragment(0, 1, 255, id, &part), t).is_none());
        }
        assert_eq!(
            table.push(fragment(0, 1, 255, 0, &part), t),
            Some((addr(), vec![7; MAX_DATAGRAM]))
        );
        empty(&table);
        let excess = vec![1; MAX_DATAGRAM];
        assert!(table.push(fragment(0, 1, 2, 0, &excess), t).is_none());
        assert!(table.push(fragment(0, 1, 2, 1, b"x"), t).is_none());
        empty(&table);
    }

    #[test]
    fn packet_and_payload_limits_preserve_unrelated_data() {
        let mut table = Fragments::default();
        let t = Instant::now();
        let bytes = vec![0; 4096];
        for id in 0..MAX_PENDING as u16 {
            assert!(table.push(fragment(1, id, 3, 1, &bytes), t).is_none());
        }
        assert_eq!(table.bytes, MAX_BYTES);
        assert!(table.push(fragment(2, 0, 2, 1, b""), t).is_none());
        assert_eq!(table.pending.len(), MAX_PENDING);
        assert!(table.push(fragment(1, 1, 3, 2, b"y"), t).is_none());
        assert_eq!(
            (table.bytes, table.parts),
            (MAX_BYTES - bytes.len(), MAX_PENDING - 1)
        );
        assert!(table.push(fragment(2, 0, 2, 1, &bytes), t).is_none());
        table.dissociate(1);
        assert_eq!(
            table.push(fragment(2, 0, 2, 0, b""), t),
            Some((addr(), bytes))
        );
        empty(&table);
    }

    #[test]
    fn empty_parts_are_bounded_and_expire_on_ordinary_traffic() {
        let mut table = Fragments::default();
        let t = Instant::now();
        for i in 0..MAX_PARTS {
            assert!(
                table
                    .push(fragment(2, (i / 128) as u16, 255, (i % 128) as u8, b""), t)
                    .is_none()
            );
        }
        assert!(table.push(fragment(3, 1, 2, 1, b""), t).is_none());
        assert_eq!((table.bytes, table.parts), (0, MAX_PARTS));
        assert_eq!(
            table.push(fragment(3, 1, 1, 0, b"ok"), t + LIFETIME),
            Some((addr(), b"ok".to_vec()))
        );
        empty(&table);
    }
}
