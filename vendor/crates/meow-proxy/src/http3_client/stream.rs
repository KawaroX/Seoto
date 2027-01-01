//! `H3Stream`: an `AsyncRead`/`AsyncWrite` view of one CONNECT stream,
//! bridged to the quiche driver over channels. Reads pull payload from a
//! per-stream channel the driver fills; writes become `Cmd::Write`, with a
//! byte budget released only once QUIC has accepted the bytes — so a slow
//! path backpressures the caller instead of growing a queue.

use super::driver::{Cmd, ReadItem};
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, Notify, Semaphore},
};
use tokio_util::sync::{PollSemaphore, PollSender};

pub(crate) const WRITE_BUFFER_BYTES: u32 = 64 * 1024;
const WRITE_CHUNK_BYTES: usize = 16 * 1024;

pub(crate) struct H3Stream {
    id: u64,
    read_rx: mpsc::Receiver<ReadItem>,
    read_notify: Arc<Notify>,
    writer: PollSender<Cmd>,
    write_capacity: PollSemaphore,
    pending: Vec<u8>,
    pending_at: usize,
    read_done: bool,
    shutdown_sent: bool,
    shutdown: Arc<AtomicBool>,
}

impl H3Stream {
    pub(crate) fn new(
        id: u64,
        read_rx: mpsc::Receiver<ReadItem>,
        read_notify: Arc<Notify>,
        cmd_tx: mpsc::Sender<Cmd>,
        capacity: Arc<Semaphore>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            id,
            read_rx,
            read_notify,
            writer: PollSender::new(cmd_tx),
            write_capacity: PollSemaphore::new(capacity),
            pending: Vec::new(),
            pending_at: 0,
            read_done: false,
            shutdown_sent: false,
            shutdown,
        }
    }

    fn drain(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.pending_at >= self.pending.len() {
            return false;
        }
        let available = &self.pending[self.pending_at..];
        let n = available.len().min(buf.remaining());
        buf.put_slice(&available[..n]);
        self.pending_at += n;
        if self.pending_at == self.pending.len() {
            // A received chunk is never reused for the next read. Drop it
            // now rather than retaining the last allocation on idle streams.
            self.pending = Vec::new();
            self.pending_at = 0;
        }
        true
    }
}

impl AsyncRead for H3Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.drain(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.read_done {
            return Poll::Ready(Ok(()));
        }
        match this.read_rx.poll_recv(cx) {
            Poll::Ready(Some(ReadItem::Data(data))) => {
                this.pending = data;
                this.pending_at = 0;
                // This is the only receiver. After releasing one slot, a
                // previously full channel has at most one free slot (the
                // driver can refill concurrently). The driver polls for FIN
                // and trailers immediately after consuming DATA. Draining
                // a non-full channel requires no extra driver turn.
                if this.read_rx.capacity() <= 1 {
                    this.read_notify.notify_one();
                }
                this.drain(buf);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(ReadItem::Eof)) => {
                this.read_done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(ReadItem::Err(kind))) => {
                this.read_done = true;
                Poll::Ready(Err(io::Error::new(kind, "HTTP/3 stream failed")))
            }
            Poll::Ready(None) => {
                this.read_done = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "HTTP/3 connection closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl H3Stream {
    /// Only a finite XHTTP packet POST knows the final byte in advance.
    /// Mark it in-band, behind all preceding writes, never via the
    /// out-of-band shutdown flag while a command may still be in flight.
    #[cfg(feature = "xhttp-h3")]
    pub(crate) async fn send_packet_body(&mut self, mut body: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        if body.is_empty() {
            return self.shutdown().await;
        }
        while !body.is_empty() {
            let n = std::future::poll_fn(|cx| self.poll_chunk(cx, body, true)).await?;
            body = &body[n..];
        }
        self.flush().await?;
        // A dropped command also releases its permit. Only the driver can
        // acknowledge that quiche actually accepted the final DATA + FIN.
        if !self.shutdown.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn poll_chunk(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
        packet: bool,
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(WRITE_CHUNK_BYTES);
        let permit = match self.write_capacity.poll_acquire_many(cx, n as u32) {
            Poll::Ready(Some(permit)) => permit,
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        };
        std::task::ready!(self.writer.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let fin = packet && n == buf.len();
        self.writer
            .send_item(Cmd::Write {
                id: self.id,
                data: buf[..n].to_vec(),
                permit,
                fin,
            })
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.shutdown_sent = fin;
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_chunk(cx, buf, false)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Every permit being free means every prior write has entered QUIC's
        // own bounded send buffer. Acquiring them registers our waker too.
        match self
            .get_mut()
            .write_capacity
            .poll_acquire_many(cx, WRITE_BUFFER_BYTES)
        {
            Poll::Ready(Some(_permit)) => Poll::Ready(Ok(())),
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(this.as_mut().poll_flush(cx))?;
        let this = this.get_mut();
        this.shutdown.store(true, Ordering::Release);
        this.shutdown_sent = true;
        // The FIN is the driver's to send; a flag plus a wake-up works even
        // when the command channel is full.
        this.read_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for H3Stream {
    fn drop(&mut self) {
        // Cancellation must work even if the command channel is full.
        self.read_rx.close();
        self.read_notify.notify_one();
    }
}

impl Unpin for H3Stream {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use tokio::io::AsyncReadExt;

    #[cfg(feature = "xhttp-h3")]
    #[tokio::test]
    async fn packet_fin_only_marks_last_fragment_and_waits_for_acceptance() {
        use tokio::io::AsyncWriteExt;
        for size in [
            1,
            WRITE_CHUNK_BYTES,
            WRITE_CHUNK_BYTES + 1,
            5 * WRITE_CHUNK_BYTES + 3,
        ] {
            let (cmd, mut commands) = mpsc::channel(1);
            let notify = Arc::new(Notify::new());
            let ack = Arc::new(AtomicBool::new(false));
            let mut stream = H3Stream::new(
                4,
                mpsc::channel(1).1,
                notify.clone(),
                cmd,
                Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
                ack.clone(),
            );
            let payload = vec![0x54; size];
            let mut sending = Box::pin(stream.send_packet_body(&payload));
            let mut sent = 0;
            while sent < size {
                assert!(futures::poll!(&mut sending).is_pending());
                let Cmd::Write {
                    id,
                    data,
                    permit,
                    fin,
                } = commands.try_recv().unwrap()
                else {
                    panic!("expected request DATA");
                };
                assert_eq!(id, 4);
                assert_eq!(data.len(), (size - sent).min(WRITE_CHUNK_BYTES));
                assert_eq!(permit.num_permits(), data.len());
                assert_eq!(data, payload[sent..sent + data.len()]);
                sent += data.len();
                assert_eq!(fin, sent == size);
                if fin {
                    assert!(!ack.load(Ordering::Acquire));
                    assert!(futures::poll!(&mut sending).is_pending());
                    ack.store(true, Ordering::Release);
                }
                drop(permit);
            }
            sending.await.unwrap();
            stream.shutdown().await.unwrap();
            assert!(!notified(&notify), "no separate FIN wakeup");
            assert!(commands.try_recv().is_err());
            assert_eq!(
                stream.write(b"x").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    #[cfg(feature = "xhttp-h3")]
    #[tokio::test]
    async fn packet_fin_empty_and_ordinary_writes_keep_original_shutdown() {
        use tokio::io::AsyncWriteExt;
        for empty_packet in [true, false] {
            let (cmd, mut commands) = mpsc::channel(1);
            let notify = Arc::new(Notify::new());
            let shutdown = Arc::new(AtomicBool::new(false));
            let mut stream = H3Stream::new(
                4,
                mpsc::channel(1).1,
                notify.clone(),
                cmd,
                Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
                shutdown.clone(),
            );
            if empty_packet {
                stream.send_packet_body(&[]).await.unwrap();
            } else {
                stream.write_all(b"stream data").await.unwrap();
                assert!(matches!(
                    commands.try_recv(),
                    Ok(Cmd::Write { fin: false, .. })
                ));
                assert!(!shutdown.load(Ordering::Acquire));
                stream.shutdown().await.unwrap();
            }
            assert!(shutdown.load(Ordering::Acquire));
            assert!(notified(&notify));
            assert!(commands.try_recv().is_err());
            stream.shutdown().await.unwrap();
            assert!(!notified(&notify));
        }
    }

    fn notified(notify: &Notify) -> bool {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        std::pin::pin!(notify.notified()).poll(&mut cx).is_ready()
    }

    #[tokio::test]
    async fn reads_release_consumed_chunks_and_only_wake_at_queue_edges() {
        let (tx, rx) = mpsc::channel(3);
        let (cmd, _commands) = mpsc::channel(1);
        let notify = Arc::new(Notify::new());
        let mut stream = H3Stream::new(
            0,
            rx,
            Arc::clone(&notify),
            cmd,
            Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
            Arc::new(AtomicBool::new(false)),
        );
        for chunk in [b"ab", b"cd", b"ef"] {
            tx.try_send(ReadItem::Data(chunk.to_vec())).unwrap();
        }
        assert_eq!(stream.read_u8().await.unwrap(), b'a');
        assert!(notified(&notify), "full channel has room again");
        assert_eq!(stream.read_u8().await.unwrap(), b'b');
        assert_eq!(stream.pending.capacity(), 0);
        assert!(!notified(&notify), "partial read stayed local");
        assert_eq!(stream.read_u16().await.unwrap(), u16::from_be_bytes(*b"cd"));
        assert!(!notified(&notify), "intermediate read");
        assert_eq!(stream.read_u16().await.unwrap(), u16::from_be_bytes(*b"ef"));
        assert_eq!(stream.pending.capacity(), 0);
        assert!(!notified(&notify), "driver already polled for FIN");
        drop(stream);
        assert!(notified(&notify), "cancellation always wakes the driver");
    }
}
