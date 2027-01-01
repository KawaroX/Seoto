use std::{io, pin::Pin};

use bytes::{Bytes, BytesMut};
use futures::sink::Sink;
use futures::stream::Stream;
use futures::task::{Context, Poll};
use tokio::sync::{
    mpsc::{Receiver, Sender},
    watch,
};
use tokio_util::sync::PollSender;

use super::core::LwipCore;
use super::tcp_listener::TcpListener;
use super::udp::UdpSocket;
use crate::Error;

/// Ingress/egress handle for the netstack. `Sink` feeds raw IP frames to the
/// core task (bounded channel — backpressure parks the caller); `Stream`
/// yields egress frames produced by the netif output hook.
///
/// Dropping the `NetStack` is the teardown trigger: the core task observes
/// the ingress channel closing, tears down every pcb deterministically on its
/// own thread, and then signals [`NetStack::core_done`]. Consumers that
/// restart generations MUST await that signal before building a new stack —
/// lwIP's pcb lists and netif are process globals, so two live cores would
/// corrupt them (the same one-live-stack contract the old global-mutex design
/// had, now enforced in exactly one place).
pub struct NetStack {
    ingress: PollSender<Bytes>,
    egress_rx: Receiver<Vec<u8>>,
    done_rx: watch::Receiver<bool>,
    mtu: u16,
}

/// A single device reader, backed by the original bounded ingress queue.
/// A queued slice owns its data until the lwIP task has copied it to a pbuf.
pub struct PacketInput {
    tx: Sender<Bytes>,
    page: BytesMut,
    mtu: usize,
}

impl PacketInput {
    /// Space for exactly one full device frame. Recycle a page only after
    /// every queued slice has been released. Never grow a partial page.
    pub fn buffer(&mut self) -> &mut [u8] {
        let mtu = self.mtu;
        &mut self.buffer_page()[..mtu]
    }

    /// Remaining writable space, at least one MTU. A batched device reader
    /// may pack several frames here, then submit each length in wire order.
    /// The same queue permits, page size and ownership apply to both APIs.
    pub fn buffer_page(&mut self) -> &mut [u8] {
        if self.page.len() < self.mtu {
            let size = (self.mtu * 3).max(16 * 1024);
            self.page.clear();
            if self.page.try_reclaim(size) {
                self.page.resize(size, 0);
            } else {
                self.page = BytesMut::zeroed(size);
            }
        }
        &mut self.page
    }

    /// Submit just the initialized prefix, waiting for space instead of
    /// dropping an IP frame when the stack is backpressured.
    pub async fn submit(&mut self, len: usize) -> io::Result<()> {
        if len == 0 || len > self.mtu || len > self.page.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let permit = self
            .tx
            .reserve()
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        permit.send(self.page.split_to(len).freeze());
        Ok(())
    }
}

impl NetStack {
    pub fn new() -> Result<(Self, TcpListener, Box<UdpSocket>), Error> {
        Self::with_mtu(1500)
    }

    /// Use the TUN device's MTU for both IP families. Values below the
    /// IPv6 minimum (1280) are rejected before touching the global stack.
    pub fn with_mtu(mtu: u16) -> Result<(Self, TcpListener, Box<UdpSocket>), Error> {
        Self::with_buffer_size_and_mtu(512, 64, mtu)
    }

    /// Build the stack and spawn the single-owner core task on the current
    /// tokio runtime. Must be called from within a runtime context.
    pub fn with_buffer_size(
        stack_buffer_size: usize,
        udp_buffer_size: usize,
    ) -> Result<(Self, TcpListener, Box<UdpSocket>), Error> {
        Self::with_buffer_size_and_mtu(stack_buffer_size, udp_buffer_size, 1500)
    }

    fn with_buffer_size_and_mtu(
        stack_buffer_size: usize,
        udp_buffer_size: usize,
        mtu: u16,
    ) -> Result<(Self, TcpListener, Box<UdpSocket>), Error> {
        if mtu < 1280 {
            return Err(Error::InvalidMtu(mtu));
        }
        let parts = LwipCore::build(stack_buffer_size, udp_buffer_size, mtu)?;

        let stack = NetStack {
            ingress: PollSender::new(parts.ingress_tx),
            egress_rx: parts.egress_rx,
            done_rx: parts.done_rx,
            mtu,
        };
        let listener = TcpListener::new(parts.accept_rx, parts.cmd_tx.clone());
        let udp = UdpSocket::new(
            parts.udp_local_addr,
            parts.udp_in_rx,
            parts.udp_out_tx,
            parts.cmd_tx,
        );

        tokio::spawn(parts.core.run());

        Ok((stack, listener, udp))
    }

    /// A watch that flips to `true` once the core task has finished its full
    /// teardown (every pcb closed, hooks cleared). Await
    /// `rx.wait_for(|done| *done)` after dropping the stack handles before
    /// constructing a successor generation.
    pub fn core_done(&self) -> watch::Receiver<bool> {
        self.done_rx.clone()
    }

    /// Give the device's two I/O loops the independent channel halves.
    /// Dropping the reader still closes ingress and starts core teardown.
    pub fn into_packet_io(self) -> io::Result<(PacketInput, Receiver<Vec<u8>>)> {
        let tx = self
            .ingress
            .get_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .clone();
        Ok((
            PacketInput {
                tx,
                page: BytesMut::new(),
                mtu: usize::from(self.mtu),
            },
            self.egress_rx,
        ))
    }
}

impl Stream for NetStack {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.egress_rx.poll_recv(cx) {
            Poll::Ready(Some(pkt)) => Poll::Ready(Some(Ok(pkt))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Sink<Vec<u8>> for NetStack {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.ingress
            .poll_reserve(cx)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack core gone"))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        self.ingress
            .send_item(Bytes::from(item))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack core gone"))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.ingress.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(mtu: usize, capacity: usize) -> (PacketInput, Receiver<Bytes>) {
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        (
            PacketInput {
                tx,
                page: BytesMut::new(),
                mtu,
            },
            rx,
        )
    }

    #[tokio::test]
    async fn packed_batch_keeps_every_frame_when_the_queue_fills() {
        for mtu in [1280, 1500, 9000, 65535] {
            let (mut input, mut frames) = pair(mtu, 1);
            let page = input.buffer_page();
            assert_eq!(page.len(), (mtu * 3).max(16 * 1024));
            page[..mtu].fill(9);
            page[mtu..mtu + 32].fill(7);
            page[mtu + 32..mtu * 2 + 32].fill(1);
            input.submit(mtu).await.unwrap();
            let mut next = Box::pin(input.submit(32));
            assert!(futures::poll!(&mut next).is_pending());
            let first = frames.recv().await.unwrap();
            next.await.unwrap();
            let second = frames.recv().await.unwrap();
            input.submit(mtu).await.unwrap();
            let third = frames.recv().await.unwrap();
            input.buffer_page().fill(0);
            assert_eq!(&first[..], &vec![9; mtu]);
            assert_eq!(&second[..], &[7; 32]);
            assert_eq!(&third[..], &vec![1; mtu]);
        }
    }

    #[tokio::test]
    async fn retained_slices_survive_page_rollover_at_every_mtu() {
        for mtu in [1280, 1500, 9000, 65535] {
            let (mut input, mut frames) = pair(mtu, 512);
            assert!(input.submit(1).await.is_err());
            for i in 0..512 {
                let len = [mtu, 53, 1, mtu - 1][i % 4];
                let span = input.buffer();
                assert_eq!(span.len(), mtu);
                span[..len].fill(i as u8);
                input.submit(len).await.unwrap();
            }
            for i in 0..512 {
                let len = [mtu, 53, 1, mtu - 1][i % 4];
                let frame = frames.recv().await.unwrap();
                assert_eq!(frame.len(), len);
                assert!(frame.iter().all(|b| *b == i as u8));
            }
            input.buffer();
            assert!(input.submit(0).await.is_err());
            assert!(input.submit(mtu + 1).await.is_err());
            drop(input);
            assert!(frames.recv().await.is_none());
        }
    }

    #[tokio::test]
    async fn cancelled_permit_does_not_consume_or_reorder_a_frame() {
        let (mut input, mut frames) = pair(1500, 1);
        input.buffer()[0] = 1;
        input.submit(1).await.unwrap();
        input.buffer()[0] = 2;
        {
            let mut next = Box::pin(input.submit(1));
            assert!(futures::poll!(&mut next).is_pending());
        }
        assert_eq!(&frames.recv().await.unwrap()[..], &[1]);
        input.submit(1).await.unwrap();
        assert_eq!(&frames.recv().await.unwrap()[..], &[2]);
        drop(frames);
        assert_eq!(
            input.submit(1).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn drained_queue_reuses_the_same_allocation() {
        let (mut input, mut frames) = pair(1500, 1);
        let initial = input.buffer().as_ptr();
        for _ in 0..10 {
            input.buffer();
            input.submit(1500).await.unwrap();
            drop(frames.recv().await.unwrap());
        }
        assert_eq!(input.buffer().as_ptr(), initial);
    }
}
