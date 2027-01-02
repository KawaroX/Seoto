//! XHTTP transport reuse shared by HTTP/2 and HTTP/3.
//!
//! Reserve a transport before opening the logical stream. A cancelled or
//! rejected open returns its reservation, and a half-close does not release it.
//! Only configured pools take this path. There is no background expiry task.
use crate::{Result, Stream, TransportError};
use rand::Rng as _;
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};

type Range = (u32, u32);

/// Inclusive ranges. Zero leaves the corresponding limit unset.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReuseSettings {
    pub max_connections: Range,
    pub max_concurrency: Range,
    pub max_reuse_times: Range,
    pub max_request_times: Range,
    pub max_reusable_secs: Range,
}

fn sample((low, high): Range) -> u32 {
    if low == high {
        low
    } else {
        rand::rng().random_range(low..=high)
    }
}

struct Entry<S> {
    slot: Arc<S>,
    active: usize,
    issued: u64,
    limit: u64,
    expiry: Option<Instant>,
}

impl<S: Default> Entry<S> {
    fn new(config: &ReuseSettings, now: Instant) -> Self {
        // The first request is an initial use, not a reuse.
        let reuse = sample(config.max_reuse_times);
        let mut limit = if reuse == 0 {
            u64::MAX
        } else {
            u64::from(reuse) + 1
        };
        if config.max_request_times.1 != 0 {
            limit = limit.min(u64::from(sample(config.max_request_times).max(1)));
        }
        let expiry = (config.max_reusable_secs.1 != 0)
            .then(|| now + Duration::from_secs(u64::from(sample(config.max_reusable_secs))));
        Self {
            slot: Arc::new(S::default()),
            active: 0,
            issued: 0,
            limit,
            expiry,
        }
    }
}

impl<S> Entry<S> {
    fn retired(&self, now: Instant) -> bool {
        self.issued >= self.limit || self.expiry.is_some_and(|at| at <= now)
    }
}

type Entries<S> = Mutex<Vec<Entry<S>>>;

/// Allocated only when explicit settings require more than one logical slot
/// or impose a per-transport limit. No capacity is allocated from config values.
pub struct ReusePool<S> {
    config: ReuseSettings,
    connections: usize,
    concurrency: usize,
    entries: Arc<Entries<S>>,
}

impl<S: Default> ReusePool<S> {
    pub fn new(config: ReuseSettings) -> Result<Option<Self>> {
        for (low, high) in [
            config.max_connections,
            config.max_concurrency,
            config.max_reuse_times,
            config.max_request_times,
            config.max_reusable_secs,
        ] {
            if low > high {
                return Err(TransportError::Config("xhttp: inverted reuse range".into()));
            }
        }
        if config.max_connections.1 <= 1
            && config.max_concurrency.1 == 0
            && config.max_reuse_times.1 == 0
            && config.max_request_times.1 == 0
            && config.max_reusable_secs.1 == 0
        {
            return Ok(None);
        }
        Ok(Some(Self {
            connections: sample(config.max_connections) as usize,
            concurrency: sample(config.max_concurrency) as usize,
            config,
            entries: Arc::default(),
        }))
    }

    pub fn reserve(&self) -> Reservation<S> {
        self.pick(true).expect("creation allowed")
    }

    /// Used before a TCP dial. Do not populate a slot until we have a stream
    /// to install into it. This avoids double-counting a miss as a new use.
    pub fn existing(&self) -> Option<Reservation<S>> {
        self.pick(false)
    }

    fn pick(&self, create: bool) -> Option<Reservation<S>> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        entries.retain(|e| e.active != 0 || !e.retired(now));
        // Fill configured transports on demand, then pick the least busy
        // eligible one. Saturation or retirement may require another slot;
        // never evict a transport that still carries a stream.
        let mut best = None;
        if entries.len() >= self.connections {
            best = entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    !e.retired(now) && (self.concurrency == 0 || e.active < self.concurrency)
                })
                .min_by_key(|(_, e)| e.active)
                .map(|(i, _)| i);
        }
        let index = match best {
            Some(i) => i,
            None if create => {
                entries.push(Entry::new(&self.config, now));
                entries.len() - 1
            }
            None => return None,
        };
        let entry = &mut entries[index];
        entry.issued += 1;
        entry.active += 1;
        Some(Reservation {
            slot: Arc::clone(&entry.slot),
            entries: Arc::downgrade(&self.entries),
            committed: false,
        })
    }

    pub fn reset(&self, clear: impl Fn(&S)) {
        let old = std::mem::take(
            &mut *self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for e in old {
            clear(&e.slot);
        }
    }
}

/// The slot stays reserved while opening a stream, including across awaits.
pub struct Reservation<S> {
    slot: Arc<S>,
    entries: Weak<Entries<S>>,
    committed: bool,
}

impl<S: Send + Sync + 'static> Reservation<S> {
    pub fn slot(&self) -> &S {
        &self.slot
    }

    pub fn hold(mut self) -> Box<dyn Send + Sync> {
        self.committed = true;
        Box::new(self)
    }

    pub fn attach(mut self, stream: Box<dyn Stream>) -> Box<dyn Stream> {
        self.committed = true;
        Box::new(Leased {
            stream,
            _lease: self,
        })
    }
}

impl<S> Drop for Reservation<S> {
    fn drop(&mut self) {
        let Some(entries) = self.entries.upgrade() else {
            return;
        };
        let mut entries = entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(index) = entries
            .iter()
            .position(|e| Arc::ptr_eq(&self.slot, &e.slot))
        else {
            return;
        };
        let e = &mut entries[index];
        e.active -= 1;
        if !self.committed {
            e.issued -= 1;
        }
        if e.active == 0 && (e.issued == 0 || e.retired(Instant::now())) {
            entries.remove(index);
        }
    }
}

struct Leased<S> {
    stream: Box<dyn Stream>,
    _lease: Reservation<S>,
}

impl<S> AsyncRead for Leased<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for Leased<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write_vectored(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}
