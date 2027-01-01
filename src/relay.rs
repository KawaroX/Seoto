//! A parked TCP flow does not own receive windows in user space. Poll a read
//! and the corresponding write against the current worker's scratch page.
//! Only bytes that could not be accepted immediately survive a yield.
use crate::flows::Counter;
use std::{
    cell::RefCell,
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const NORMAL_READ: usize = 64 * 1024;
const BULK_READ: usize = 128 * 1024;
thread_local! {
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; BULK_READ].into_boxed_slice());
}

/// A framed writer needs the plaintext only after a read succeeds. Discard
/// a bulk allocation on Pending, while reusing it through a busy poll.
pub(crate) async fn read_chunk<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
) -> io::Result<()> {
    buf.clear();
    poll_fn(|cx| {
        SCRATCH.with_borrow_mut(|scratch| {
            let mut part = ReadBuf::new(&mut scratch[..limit.min(BULK_READ)]);
            match Pin::new(&mut *r).poll_read(cx, &mut part) {
                Poll::Pending => {
                    if buf.capacity() > 4096 {
                        *buf = Vec::new();
                    }
                    Poll::Pending
                }
                Poll::Ready(result) => {
                    result?;
                    buf.extend_from_slice(part.filled());
                    Poll::Ready(Ok(()))
                }
            }
        })
    })
    .await
}

#[derive(Default)]
struct Pipe {
    pending: Vec<u8>,
    offset: usize,
    flush: bool,
    eof: bool,
    closed: bool,
    bulk: bool,
}
impl Pipe {
    fn pump<R: AsyncRead + Unpin + ?Sized, W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        r: &mut R,
        w: &mut W,
        buf: &mut [u8],
        count: &Counter,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        let mut w = Pin::new(w);
        let mut r = Pin::new(r);
        // Bound CPU service time independently of stream framing or TLS.
        let mut budget: usize = 512 * 1024;
        // Only carry the larger read across a voluntary fairness yield.
        // Any read/write stall, including a blocked flush, clears the hint.
        let mut window = if std::mem::take(&mut self.bulk) {
            BULK_READ
        } else {
            NORMAL_READ
        };
        for _ in 0..16 {
            if budget == 0 {
                break;
            }
            if self.eof {
                ready!(w.as_mut().poll_shutdown(cx))?;
                self.closed = true;
                return Poll::Ready(Ok(()));
            }
            if !self.pending.is_empty() {
                let n = ready!(w.as_mut().poll_write(cx, &self.pending[self.offset..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                budget = budget.saturating_sub(n);
                count.add(n);
                self.flush = true;
                self.offset += n;
                if self.offset == self.pending.len() {
                    self.pending = Vec::new();
                    self.offset = 0;
                }
                continue;
            }
            let mut part = ReadBuf::new(&mut buf[..window.min(budget)]);
            match r.as_mut().poll_read(cx, &mut part) {
                Poll::Ready(result) => result?,
                Poll::Pending => {
                    if self.flush {
                        ready!(w.as_mut().poll_flush(cx))?;
                        self.flush = false;
                    }
                    return Poll::Pending;
                }
            }
            let data = part.filled();
            if data.is_empty() {
                self.eof = true;
                continue;
            }
            let n = match w.as_mut().poll_write(cx, data) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(result) => result?,
                Poll::Pending => {
                    self.pending.extend_from_slice(data);
                    return Poll::Pending;
                }
            };
            budget = budget.saturating_sub(n);
            count.add(n);
            self.flush = true;
            if n < data.len() {
                self.pending.extend_from_slice(&data[n..]);
                window = NORMAL_READ;
            } else if n >= NORMAL_READ {
                // One complete, unblocked 64 KiB transfer in this poll is
                // evidence of bulk traffic. Batch subsequent syscalls without
                // growing idle connections or changing the fairness budget.
                window = BULK_READ;
            }
        }
        self.bulk = budget == 0 && window == BULK_READ && self.pending.is_empty();
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

pub fn copy<
    'a,
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
>(
    a: &'a mut A,
    b: &'a mut B,
    up: &'a Counter,
    down: &'a Counter,
    coalesce_first: bool,
) -> impl Future<Output = io::Result<()>> + 'a {
    copy_with_prefix(a, b, up, down, coalesce_first, Vec::new())
}

/// Replay every byte consumed by the inbound parser, using the same
/// short-write, cancellation, half-close and accounting path as live data.
pub async fn copy_with_prefix<
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
>(
    a: &mut A,
    b: &mut B,
    up: &Counter,
    down: &Counter,
    mut coalesce_first: bool,
    prefix: Vec<u8>,
) -> io::Result<()> {
    let mut tx = Pipe::default();
    if !prefix.is_empty() {
        tx.pending = prefix;
    } else {
        drop(prefix);
    }
    let mut rx = Pipe::default();
    let mut grace = None;
    poll_fn(|cx| {
        SCRATCH.with_borrow_mut(|page| {
            let forward = tx.pump(cx, a, b, page, up)?;
            if coalesce_first {
                // The peer only just received CONNECT success. An immediate
                // reverse read flushes a deferred VLESS header on its own,
                // making the TLS ClientHello wait a full packet-up interval.
                // Keep polling the client while deferring that read at most
                // one timer tick. Never delay a write, EOF or backpressure.
                if !tx.eof
                    && tx.pending.is_empty()
                    && up.local.load(std::sync::atomic::Ordering::Relaxed) == 0
                {
                    let timer = grace.get_or_insert_with(|| {
                        Box::pin(tokio::time::sleep(std::time::Duration::from_millis(1)))
                    });
                    if timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                coalesce_first = false;
                grace = None;
            }
            let reverse = rx.pump(cx, b, a, page, down)?;
            if forward.is_ready() && reverse.is_ready() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn bulk_hint_survives_only_a_full_fairness_yield() {
        use std::sync::atomic::Ordering::Relaxed;
        struct Reader {
            sizes: Vec<usize>,
            stalled: bool,
        }
        impl AsyncRead for Reader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.sizes.push(buf.remaining());
                if self.stalled {
                    return Poll::Pending;
                }
                buf.advance(buf.remaining());
                Poll::Ready(Ok(()))
            }
        }
        let mut input = Reader {
            sizes: vec![],
            stalled: false,
        };
        let mut output = tokio::io::sink();
        let mut pipe = Pipe::default();
        let count = Counter::default();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut page = vec![0; BULK_READ];
        for expected in [NORMAL_READ, BULK_READ] {
            let before = count.local.load(Relaxed);
            input.sizes.clear();
            assert!(
                pipe.pump(&mut cx, &mut input, &mut output, &mut page, &count)
                    .is_pending()
            );
            assert_eq!(input.sizes[0], expected);
            assert_eq!(count.local.load(Relaxed) - before, 512 * 1024);
            assert_eq!(pipe.pending.capacity(), 0);
        }
        assert_eq!(input.sizes, [BULK_READ; 4]);
        input.stalled = true;
        input.sizes.clear();
        for _ in 0..2 {
            assert!(
                pipe.pump(&mut cx, &mut input, &mut output, &mut page, &count)
                    .is_pending()
            );
        }
        assert_eq!(input.sizes, [BULK_READ, NORMAL_READ]);
        assert_eq!(count.local.load(Relaxed), 1024 * 1024);
    }

    #[tokio::test]
    async fn parsed_prefix_is_forwarded_once_before_the_stream_and_counted() {
        use std::sync::atomic::Ordering::Relaxed;
        let (mut client, mut left) = tokio::io::duplex(16);
        let (mut right, mut peer) = tokio::io::duplex(3);
        let (up, down) = (Counter::default(), Counter::default());
        let check = async {
            client.write_all(b"tail").await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = vec![];
            peer.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"header-tail");
            peer.write_all(b"ok").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut reply = vec![];
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"ok");
        };
        let relay = copy_with_prefix(
            &mut left,
            &mut right,
            &up,
            &down,
            false,
            b"header-".to_vec(),
        );
        let (out, ()) = tokio::join!(relay, check);
        out.unwrap();
        assert_eq!(up.local.load(Relaxed), 11);
        assert_eq!(down.local.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn paced_header_gives_a_ready_client_the_first_write_without_losing_data() {
        use std::sync::atomic::Ordering::Relaxed;
        let (mut client, mut a) = tokio::io::duplex(32);
        let (mut b, mut server) = tokio::io::duplex(32);
        let (up, down) = (Counter::default(), Counter::default());
        server.write_all(b"reply").await.unwrap();
        let mut relay = Box::pin(copy(&mut a, &mut b, &up, &down, true));
        assert!(futures::poll!(&mut relay).is_pending());
        assert_eq!(down.local.load(Relaxed), 0);
        client.write_all(b"first").await.unwrap();
        assert!(futures::poll!(&mut relay).is_pending());
        assert_eq!((up.local.load(Relaxed), down.local.load(Relaxed)), (5, 5));
        let mut data = [0; 5];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"first");
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"reply");
    }

    #[tokio::test]
    async fn paced_header_always_falls_back_for_server_first_peers() {
        let (mut client, mut a) = tokio::io::duplex(32);
        let (mut b, mut server) = tokio::io::duplex(32);
        let (up, down) = (Counter::default(), Counter::default());
        server.write_all(b"hi").await.unwrap();
        let relay = copy(&mut a, &mut b, &up, &down, true);
        tokio::select! {
            result = relay => panic!("closed early {result:?}"),
            result = client.read_u16() => assert_eq!(result.unwrap(), u16::from_be_bytes(*b"hi")),
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => panic!("stuck header"),
        }
    }

    #[tokio::test]
    async fn bulk_partial_write_preserves_tail_and_allows_reverse_traffic() {
        use std::sync::atomic::Ordering::Relaxed;
        let bytes: Vec<_> = (0..BULK_READ * 5 + 37).map(|i| (i % 251) as u8).collect();
        let (mut client, mut a) = tokio::io::duplex(bytes.len());
        let (mut b, mut server) = tokio::io::duplex(NORMAL_READ + 997);
        client.write_all(&bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let (up, down) = (Counter::default(), Counter::default());
        let peer = async {
            server.write_all(b"ready").await.unwrap();
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"ready");
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, bytes);
        };
        let (out, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(copy(&mut a, &mut b, &up, &down, false), peer)
        })
        .await
        .unwrap();
        out.unwrap();
        assert_eq!(up.local.load(Relaxed), bytes.len() as u64);
        assert_eq!(down.local.load(Relaxed), 5);
    }

    #[tokio::test]
    async fn backpressure_and_half_close() {
        let (mut a, mut b) = tokio::io::duplex(2048);
        let (mut c, mut d) = tokio::io::duplex(31);
        let payload = vec![77; 131072];
        let (up, down) = (Counter::default(), Counter::default());
        let client = async {
            a.write_all(&payload).await.unwrap();
            a.shutdown().await.unwrap();
            let mut data = vec![];
            a.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, payload);
        };
        let server = async {
            let mut data = vec![];
            d.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, payload);
            d.write_all(&data).await.unwrap();
            d.shutdown().await.unwrap();
        };
        let (out, _, _) = tokio::join!(copy(&mut b, &mut c, &up, &down, false), client, server);
        out.unwrap();
        assert_eq!(
            up.local.load(std::sync::atomic::Ordering::Relaxed),
            payload.len() as u64
        );
        assert_eq!(
            down.local.load(std::sync::atomic::Ordering::Relaxed),
            payload.len() as u64
        );
    }
}
