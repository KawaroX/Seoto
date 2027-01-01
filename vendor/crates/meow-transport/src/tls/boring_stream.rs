//! [`BoringTlsStream`] — BoringSSL stream wrapper providing adaptive
//! read-ahead, non-blocking bulk write batching, XTLS-Vision raw passthrough
//! switches, and opt-in multi-record bulk decryption.

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::BufMut;
use foreign_types::ForeignTypeRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::Stream;

const INITIAL_READ_AHEAD: usize = 18 * 1024 + 512;
const BULK_READ_AHEAD: usize = 68 * 1024;
const TLS_RECORD_PLAINTEXT_CAP: usize = 16 * 1024;
const MAX_WRITE_BATCH: usize = 4 * TLS_RECORD_PLAINTEXT_CAP;
const TLS_RECORD_OVERHEAD_CAP: usize = 64;

thread_local! {
    // One empty allocation per worker, shared by read-ahead and bulk writes.
    // Take ownership before polling: the
    // inner stream may itself be TLS and need another scratch buffer.
    static CIPHERTEXT: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

fn take_ciphertext(required: usize) -> Vec<u8> {
    let spare = CIPHERTEXT.take();
    if spare.capacity() >= required {
        spare
    } else {
        Vec::with_capacity(required)
    }
}

fn recycle_ciphertext(buf: &mut Vec<u8>) {
    let mut empty = std::mem::take(buf);
    // Never pin an oversized allocation due to an unusual record sequence.
    if empty.capacity() == 0 || empty.capacity() > BULK_READ_AHEAD {
        return;
    }
    empty.clear();
    CIPHERTEXT.with(|slot| {
        // A nested TLS layer may have returned its buffer first.
        let other = slot.take();
        slot.set(if other.capacity() > empty.capacity() {
            other
        } else {
            empty
        });
    });
}

pub(crate) struct BufferedTlsIo<S> {
    inner: S,
    // Only retained between polls when read-ahead left bytes for this stream.
    read_buf: Vec<u8>,
    read_pos: usize,
    bulk_read_ahead: bool,
    read_passthrough: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_batching: bool,
}

impl<S> BufferedTlsIo<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            bulk_read_ahead: false,
            read_passthrough: false,
            write_buf: Vec::new(),
            write_pos: 0,
            write_batching: false,
        }
    }

    pub(crate) fn enter_read_passthrough(&mut self) {
        // Any unread tail still precedes the next raw read.
        self.read_passthrough = true;
    }

    pub(crate) fn enter_write_passthrough(&mut self) {
        self.write_batching = false;
        if self.write_pos == self.write_buf.len() {
            self.write_pos = 0;
            recycle_ciphertext(&mut self.write_buf);
        }
    }

    fn begin_write_batch(&mut self, expected_wire_bytes: usize) {
        debug_assert!(!self.has_pending_write());
        debug_assert!(self.write_buf.is_empty());
        self.write_batching = true;
        self.write_buf = take_ciphertext(expected_wire_bytes);
    }

    fn end_write_batch(&mut self) {
        self.write_batching = false;
        if self.write_buf.is_empty() {
            recycle_ciphertext(&mut self.write_buf);
        }
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    fn has_complete_tls_record(&self) -> bool {
        let avail = self.read_buf.len() - self.read_pos;
        if avail < 5 {
            return false;
        }
        let body_len = u16::from_be_bytes([
            self.read_buf[self.read_pos + 3],
            self.read_buf[self.read_pos + 4],
        ]) as usize;
        avail >= 5 + body_len
    }

    fn release_read_buf(&mut self) {
        self.read_pos = 0;
        recycle_ciphertext(&mut self.read_buf);
    }

    fn drain_read_buf(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let avail = self.read_buf.len() - self.read_pos;
        if avail == 0 {
            return false;
        }
        let take = avail.min(buf.remaining());
        buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
        self.read_pos += take;
        if self.read_pos == self.read_buf.len() {
            self.release_read_buf();
        }
        true
    }
}

impl<S: AsyncWrite + Unpin> BufferedTlsIo<S> {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "boring tls: zero write while draining batch",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_pos = 0;
        if self.write_buf.capacity() != 0 {
            recycle_ciphertext(&mut self.write_buf);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BufferedTlsIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.drain_read_buf(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.read_passthrough {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let window = if this.bulk_read_ahead {
            BULK_READ_AHEAD
        } else {
            INITIAL_READ_AHEAD
        };
        this.read_buf = take_ciphertext(window);
        // read_buf treats spare capacity as uninitialized. The next reader
        // sees none of the previous contents, even if it initializes a slice
        // itself. Limit the read by this connection's window, not capacity.
        let result = {
            let mut dst = (&mut this.read_buf).limit(window);
            let read = std::pin::pin!(this.inner.read_buf(&mut dst));
            read.poll(cx)
        };
        if this.read_buf.is_empty() {
            // Pending, EOF or error: no prefix was committed by read_buf.
            this.release_read_buf();
        } else {
            this.bulk_read_ahead |= this.read_buf.len() == window;
            this.drain_read_buf(buf);
        }
        result.map_ok(|_| ())
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BufferedTlsIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Never drain mid-batch: a `Pending` from `BIO_write` after BoringSSL
        // seals record N would strand ciphertext in `wpend_buf` while
        // `BoringTlsStream::poll_write` reports only records `0..N` consumed.
        if this.write_batching {
            this.write_buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        !self.has_pending_write() && self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) struct BoringTlsStream {
    tls: tokio_boring::SslStream<BufferedTlsIo<Box<dyn Stream>>>,
    raw_read: bool,
    raw_write: bool,
    bulk_read: bool,
    /// Direct single-record `SSL_write` returned `Pending`; BoringSSL still
    /// holds that record internally and must finish flushing it before
    /// batching or switching writes to raw passthrough.
    tls_write_pending: bool,
    pending_read_err: Option<io::Error>,
    pending_write_err: Option<io::Error>,
}

impl BoringTlsStream {
    pub(super) fn new(tls: tokio_boring::SslStream<BufferedTlsIo<Box<dyn Stream>>>) -> Self {
        Self {
            tls,
            raw_read: false,
            raw_write: false,
            bulk_read: false,
            tls_write_pending: false,
            pending_read_err: None,
            pending_write_err: None,
        }
    }

    pub(crate) fn enable_bulk_read(&mut self) -> bool {
        if self.raw_read {
            return false;
        }
        self.bulk_read = true;
        true
    }

    pub(crate) fn enable_raw_read_passthrough(&mut self) -> bool {
        if self.bulk_read {
            tracing::warn!("BoringSSL raw read switch refused: bulk multi-record read enabled");
            return false;
        }
        let ssl = self.tls.ssl();
        // SAFETY: `ssl` is the live `SSL` owned by `self.tls`;
        // `SSL_has_pending` only reads its buffer lengths.
        let stranded =
            ssl.pending() == 0 && unsafe { boring_sys::SSL_has_pending(ssl.as_ptr()) } != 0;
        if stranded {
            tracing::warn!("BoringSSL raw read switch refused: ciphertext already buffered");
            return false;
        }
        self.raw_read = true;
        self.tls.get_mut().enter_read_passthrough();
        tracing::debug!("BoringSSL TLS raw read passthrough enabled");
        true
    }

    pub(crate) fn enable_raw_write_passthrough(&mut self) -> bool {
        if self.tls_write_pending {
            tracing::warn!("BoringSSL raw write switch refused: a TLS record is still pending");
            return false;
        }
        self.raw_write = true;
        self.tls.get_mut().enter_write_passthrough();
        tracing::debug!("BoringSSL TLS raw write passthrough enabled");
        true
    }
}

impl AsyncRead for BoringTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.tls.ssl().pending() == 0 {
            if let Some(err) = this.pending_read_err.take() {
                return Poll::Ready(Err(err));
            }
            if this.raw_read {
                return Pin::new(this.tls.get_mut()).poll_read(cx, buf);
            }
        }

        let before = buf.filled().len();
        ready!(Pin::new(&mut this.tls).poll_read(cx, buf))?;
        if !this.bulk_read || this.raw_read || buf.filled().len() == before {
            return Poll::Ready(Ok(()));
        }

        while buf.remaining() > 0
            && (this.tls.ssl().pending() > 0 || this.tls.get_ref().has_complete_tls_record())
        {
            let prev = buf.filled().len();
            match Pin::new(&mut this.tls).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == prev {
                        break;
                    }
                }
                Poll::Pending => break,
                Poll::Ready(Err(e)) => {
                    this.pending_read_err = Some(e);
                    break;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BoringTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.tls_write_pending || buf.len() <= TLS_RECORD_PLAINTEXT_CAP {
            let res = Pin::new(&mut this.tls).poll_write(cx, buf);
            this.tls_write_pending = res.is_pending();
            return res;
        }

        let chunk_len = buf.len().min(MAX_WRITE_BATCH);
        let records = chunk_len.div_ceil(TLS_RECORD_PLAINTEXT_CAP);
        let mut written = 0usize;
        let mut batch_err = None;
        this.tls
            .get_mut()
            .begin_write_batch(chunk_len + records * TLS_RECORD_OVERHEAD_CAP);
        while written < chunk_len {
            match Pin::new(&mut this.tls).poll_write(cx, &buf[written..chunk_len]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    written += n;
                    this.tls_write_pending = false;
                }
                Poll::Pending => {
                    this.tls_write_pending = true;
                    break;
                }
                Poll::Ready(Err(e)) => {
                    this.tls_write_pending = false;
                    batch_err = Some(e);
                    break;
                }
            }
        }
        this.tls.get_mut().end_write_batch();

        if written == 0 {
            return match batch_err {
                Some(e) => Poll::Ready(Err(e)),
                None => Poll::Pending,
            };
        }
        this.pending_write_err = batch_err;
        match this.tls.get_mut().poll_drain_write(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(written)),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_write_vectored(cx, bufs);
        }
        let buf = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map_or(&[][..], |b| &**b);
        Pin::new(this).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.raw_write && self.tls.get_ref().is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_flush(cx);
        }
        Pin::new(&mut this.tls).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_shutdown(cx);
        }
        Pin::new(&mut this.tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::server::{TlsServer, TlsServerConfig};
    use crate::tls::{TlsConfig, TlsLayer};
    use crate::Transport;
    use std::collections::VecDeque;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    struct CountingIo {
        reads: VecDeque<Vec<u8>>,
        read_calls: Arc<AtomicUsize>,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        max_write: usize,
        pend_writes: bool,
    }

    impl AsyncRead for CountingIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(mut chunk) = self.reads.pop_front() {
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.reads.push_front(chunk.split_off(take));
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CountingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pend_writes {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let take = buf.len().min(self.max_write);
            self.writes.lock().unwrap().push(buf[..take].to_vec());
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_once<S: AsyncRead + Unpin>(stream: &mut S, out: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = ReadBuf::new(out);
        Pin::new(stream)
            .poll_read(&mut cx, &mut buf)
            .map_ok(|()| buf.filled().len())
    }

    #[test]
    fn buffered_tls_io_idle_readers_reuse_empty_storage_without_exposing_prior_bytes() {
        struct Probe {
            step: u8,
            expected_ptr: usize,
        }
        impl AsyncRead for Probe {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                assert_eq!(buf.remaining(), INITIAL_READ_AHEAD);
                assert_eq!(buf.filled().as_ptr() as usize, self.expected_ptr);
                assert!(buf.initialized().is_empty());
                // An inner transport may initialize or modify spare bytes
                // even when it does not commit any data to the caller.
                let prefix = buf.initialize_unfilled_to(32);
                assert!(prefix.iter().all(|b| *b == 0));
                prefix.fill(0xaa);
                self.step += 1;
                match self.step {
                    1 => Poll::Pending,
                    2 => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                    3 => {
                        buf.advance(32);
                        Poll::Ready(Ok(()))
                    }
                    4 => Poll::Ready(Ok(())),
                    _ => unreachable!(),
                }
            }
        }

        let cached = Vec::with_capacity(BULK_READ_AHEAD);
        let expected_ptr = cached.as_ptr() as usize;
        CIPHERTEXT.set(cached);
        let mut readers: Vec<_> = (0..256)
            .map(|_| {
                BufferedTlsIo::new(Probe {
                    step: 0,
                    expected_ptr,
                })
            })
            .collect();
        for step in 1..=4 {
            for io in &mut readers {
                let mut out = [0; 32];
                let poll = poll_once(io, &mut out);
                match step {
                    1 => assert!(poll.is_pending()),
                    2 => assert!(
                        matches!(poll, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset)
                    ),
                    3 => {
                        assert!(matches!(poll, Poll::Ready(Ok(32))));
                        assert_eq!(out, [0xaa; 32]);
                    }
                    4 => assert!(matches!(poll, Poll::Ready(Ok(0)))),
                    _ => unreachable!(),
                }
                if step != 3 {
                    assert_eq!(out, [0; 32]);
                }
                assert_eq!(io.read_buf.capacity(), 0);
                assert_eq!(io.read_pos, 0);
                assert!(!io.bulk_read_ahead);
            }
        }
        let cached = CIPHERTEXT.take();
        assert_eq!(cached.as_ptr() as usize, expected_ptr);
        assert!(cached.is_empty());
    }

    #[tokio::test]
    async fn buffered_tls_io_read_window_follows_each_stream_across_partial_reads() {
        let mut wire = vec![0x11; INITIAL_READ_AHEAD + 2 * BULK_READ_AHEAD];
        wire[INITIAL_READ_AHEAD..INITIAL_READ_AHEAD + BULK_READ_AHEAD].fill(0x22);
        wire[INITIAL_READ_AHEAD + BULK_READ_AHEAD..].fill(0x33);
        let mut first = BufferedTlsIo::new(wire.as_slice());
        let mut out = vec![0; BULK_READ_AHEAD];
        assert_eq!(first.read(&mut out[..5]).await.unwrap(), 5);
        assert_eq!(first.read_buf.len(), INITIAL_READ_AHEAD);
        assert!(first.bulk_read_ahead);
        let mut other = BufferedTlsIo::new(&b"other stream"[..]);
        assert_eq!(other.read(&mut out).await.unwrap(), 12);
        assert_eq!(&out[..12], b"other stream");
        assert_eq!(other.read_buf.capacity(), 0);
        let n = first.read(&mut out).await.unwrap();
        assert_eq!(n, INITIAL_READ_AHEAD - 5);
        assert!(out[..n].iter().all(|b| *b == 0x11));
        assert_eq!(first.read_buf.capacity(), 0);
        for byte in [0x22, 0x33] {
            assert_eq!(first.read(&mut out).await.unwrap(), BULK_READ_AHEAD);
            assert!(out.iter().all(|b| *b == byte));
            assert_eq!(first.read_buf.capacity(), 0);
            // A bulk allocation on this worker must not increase the
            // first read for a different connection.
            let mut fresh = BufferedTlsIo::new(wire.as_slice());
            assert_eq!(fresh.read(&mut out).await.unwrap(), INITIAL_READ_AHEAD);
            assert_eq!(fresh.read_buf.capacity(), 0);
        }
    }

    #[tokio::test]
    async fn buffered_tls_io_nested_reads_and_vision_preserve_both_unread_tails() {
        let (mut tx, rx) = tokio::io::duplex(BULK_READ_AHEAD);
        let mut inner = BufferedTlsIo::new(rx);
        let mut out = vec![0; BULK_READ_AHEAD];
        tx.write_all(&out[..INITIAL_READ_AHEAD]).await.unwrap();
        assert_eq!(inner.read(&mut out).await.unwrap(), INITIAL_READ_AHEAD);
        let mut outer = BufferedTlsIo::new(inner);
        assert!(poll_once(&mut outer, &mut out).is_pending());
        assert_eq!(outer.read_buf.capacity(), 0);
        assert_eq!(outer.inner.read_buf.capacity(), 0);

        let wire: Vec<_> = (0..BULK_READ_AHEAD).map(|i| (i % 251) as u8).collect();
        tx.write_all(&wire).await.unwrap();
        outer.read_exact(&mut out[..1]).await.unwrap();
        assert_eq!(outer.read_buf.len(), INITIAL_READ_AHEAD);
        assert_eq!(outer.inner.read_buf.len(), BULK_READ_AHEAD);
        assert_ne!(outer.read_buf.as_ptr(), outer.inner.read_buf.as_ptr());
        outer.enter_read_passthrough();
        outer.read_exact(&mut out[1..]).await.unwrap();
        assert_eq!(out, wire);
        assert_eq!(outer.read_buf.capacity(), 0);
        assert_eq!(outer.inner.read_buf.capacity(), 0);
        tx.write_all(b"after-switch").await.unwrap();
        outer.read_exact(&mut out[..12]).await.unwrap();
        assert_eq!(&out[..12], b"after-switch");
        assert_eq!(outer.read_buf.capacity(), 0);
    }

    #[tokio::test]
    async fn buffered_tls_io_read_ahead_coalesces_header_and_body_and_widens() {
        let read_calls = Arc::new(AtomicUsize::new(0));
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 100]);
        wire.extend_from_slice(&[0xAA; 100]);
        wire.extend_from_slice(b"raw-tail");

        let mut io = BufferedTlsIo::new(CountingIo {
            reads: VecDeque::from([wire]),
            read_calls: Arc::clone(&read_calls),
            writes: Arc::new(Mutex::new(Vec::new())),
            max_write: 65536,
            pend_writes: false,
        });

        let mut hdr = [0u8; 5];
        io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr, &[0x17, 0x03, 0x03, 0x00, 100]);
        let mut body = [0u8; 100];
        io.read_exact(&mut body).await.unwrap();
        assert_eq!(body, [0xAA; 100]);
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);

        io.enter_read_passthrough();
        let mut raw = [0u8; 8];
        io.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-tail");
        assert_eq!(io.read_buf.capacity(), 0);
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn drained_batches_share_storage_but_backpressure_keeps_ownership() {
        CIPHERTEXT.set(Vec::new());
        let (wire, mut reader) = tokio::io::duplex(7);
        let mut slow = BufferedTlsIo::new(wire);
        slow.begin_write_batch(MAX_WRITE_BATCH);
        slow.write_all(b"seven!!kept").await.unwrap();
        slow.end_write_batch();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(slow.poll_drain_write(&mut cx).is_pending());
        assert_eq!(slow.write_pos, 7);
        let pending = slow.write_buf.as_ptr();
        slow.enter_write_passthrough();
        let mut held = Vec::new();
        let mut address = None;
        for i in 0..256 {
            let mut fast = BufferedTlsIo::new(tokio::io::sink());
            fast.begin_write_batch(MAX_WRITE_BATCH);
            assert!(fast.write_buf.is_empty());
            let ptr = fast.write_buf.as_ptr();
            assert_ne!(ptr, pending);
            assert_eq!(*address.get_or_insert(ptr), ptr);
            fast.write_all(&[i as u8; 32]).await.unwrap();
            fast.end_write_batch();
            fast.flush().await.unwrap();
            assert_eq!(fast.write_buf.capacity(), 0);
            held.push(fast);
        }
        let mut head = [0; 7];
        reader.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"seven!!");
        slow.write_all(b"raw").await.unwrap();
        reader.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"keptraw");
        assert_eq!(slow.write_buf.capacity(), 0);
    }

    #[tokio::test]
    async fn buffered_tls_io_batches_writes_without_draining_mid_batch() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut io = BufferedTlsIo::new(CountingIo {
            reads: VecDeque::new(),
            read_calls: Arc::new(AtomicUsize::new(0)),
            writes: Arc::clone(&writes),
            max_write: 128 * 1024,
            pend_writes: true,
        });

        io.begin_write_batch(32 * 1024);
        for _ in 0..5 {
            io.write_all(&[0x11; 16 * 1024 + 512]).await.unwrap();
        }
        io.end_write_batch();
        assert!(writes.lock().unwrap().is_empty());
        assert_eq!(io.write_buf.len(), 5 * (16 * 1024 + 512));

        io.inner.pend_writes = false;
        io.flush().await.unwrap();

        let recorded = writes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].len(), 5 * (16 * 1024 + 512));
    }

    struct ThrottledDuplex {
        inner: DuplexStream,
        throttle_writes: Arc<AtomicBool>,
        max_write: usize,
        flip_pend: bool,
        corrupt_tail: Arc<AtomicBool>,
    }

    impl AsyncRead for ThrottledDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if self.corrupt_tail.swap(false, Ordering::SeqCst) && buf.filled().len() > before {
                let last = buf.filled().len() - 1;
                buf.filled_mut()[last] ^= 0xFF;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ThrottledDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.throttle_writes.load(Ordering::Relaxed) {
                self.flip_pend = !self.flip_pend;
                if self.flip_pend {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let limit = buf.len().min(self.max_write);
                return Pin::new(&mut self.inner).poll_write(cx, &buf[..limit]);
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn duplex_tls_pair() -> (
        Box<dyn Stream>,
        Box<dyn Stream>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
    ) {
        let generated = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let server = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: generated.cert.pem().into_bytes(),
            private_key_pem: generated.key_pair.serialize_pem().into_bytes(),
            alpn: vec![],
        })
        .unwrap();
        let client_layer = TlsLayer::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new("example.test")
        })
        .unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
        let throttle = Arc::new(AtomicBool::new(false));
        let corrupt = Arc::new(AtomicBool::new(false));
        let c_wrapped = ThrottledDuplex {
            inner: c_raw,
            throttle_writes: Arc::clone(&throttle),
            max_write: 1024,
            flip_pend: false,
            corrupt_tail: Arc::clone(&corrupt),
        };
        let (c_res, s_res) = tokio::join!(
            client_layer.connect(Box::new(c_wrapped)),
            server.accept(Box::new(s_raw)),
        );
        (c_res.unwrap(), s_res.unwrap(), throttle, corrupt)
    }

    #[tokio::test]
    async fn boring_stream_batched_and_moving_writes_survive_backpressure() {
        let (mut client, mut server, throttle, _corrupt) = duplex_tls_pair().await;
        assert!(crate::enable_bulk_read(&mut *server));
        throttle.store(true, Ordering::Relaxed);

        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received
        });

        let mut expected = Vec::new();
        // 1) 64 KiB batched write followed immediately by a different tiny buffer
        // while the batch is still draining under backpressure.
        let big: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let n = client.write(&big).await.unwrap();
        assert_eq!(n, big.len());
        expected.extend_from_slice(&big);

        let tiny = [0x5Au8; 37];
        client.write_all(&tiny).await.unwrap();
        expected.extend_from_slice(&tiny);

        // 2) Single-record (`<= 16 KiB`) write retried from a relocated heap buffer
        // after `Pending` (`ACCEPT_MOVING_WRITE_BUFFER`).
        let single_data = vec![0xA5u8; 8192];
        let mut relocated = single_data.clone();
        let mut written_single = false;
        std::future::poll_fn(
            |cx| match Pin::new(&mut *client).poll_write(cx, &relocated) {
                Poll::Pending => {
                    let mut moved = Vec::with_capacity(relocated.len() + 64);
                    moved.extend_from_slice(&relocated);
                    relocated = moved;
                    Poll::Pending
                }
                Poll::Ready(Ok(n)) => {
                    assert_eq!(n, 8192);
                    written_single = true;
                    Poll::Ready(())
                }
                Poll::Ready(Err(e)) => panic!("moving write buffer retry failed: {e}"),
            },
        )
        .await;
        assert!(written_single);
        expected.extend_from_slice(&single_data);

        client.shutdown().await.unwrap();
        let got = reader.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn boring_stream_bulk_read_preserves_valid_prefix_before_corrupt_record_error() {
        let (mut client, mut server, _throttle, corrupt) = duplex_tls_pair().await;
        assert!(crate::enable_bulk_read(&mut *client));

        let rec1 = vec![0x31u8; 4096];
        let rec2 = vec![0x32u8; 4096];
        server.write_all(&rec1).await.unwrap();
        server.flush().await.unwrap();
        server.write_all(&rec2).await.unwrap();
        server.flush().await.unwrap();

        corrupt.store(true, Ordering::SeqCst);
        let mut out = vec![0u8; 16 * 1024];
        let n = client.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], &rec1[..]);

        let err = client.read(&mut out).await.unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::WouldBlock);
    }
}
