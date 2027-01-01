use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::{io, net::SocketAddr, pin::Pin};

use futures::stream::Stream;
use futures::task::{Context, Poll};
use futures::StreamExt;
use tokio::sync::mpsc::{error::TrySendError, Permit, Receiver, Sender, UnboundedSender};

use super::core::{Cmd, UdpOut};

pub type UdpPkt = (Vec<u8>, SocketAddr, SocketAddr);

/// Pure-channel UDP handle. Inbound datagrams are pushed by `udp_recv_cb` on
/// the core task; outbound datagrams travel a bounded channel the core drains
/// into `udp_sendto`.
pub struct UdpSocket {
    local_addr: SocketAddr,
    in_rx: Receiver<UdpPkt>,
    out_tx: Sender<UdpOut>,
    cmd_tx: UnboundedSender<Cmd>,
}

impl UdpSocket {
    pub(crate) fn new(
        local_addr: SocketAddr,
        in_rx: Receiver<UdpPkt>,
        out_tx: Sender<UdpOut>,
        cmd_tx: UnboundedSender<Cmd>,
    ) -> Box<Self> {
        Box::new(UdpSocket {
            local_addr,
            in_rx,
            out_tx,
            cmd_tx,
        })
    }

    pub fn split(self: Box<Self>) -> (SendHalf, RecvHalf) {
        (
            SendHalf {
                out_tx: self.out_tx.clone(),
                cmd_tx: self.cmd_tx.clone(),
                kick_pending: Arc::new(AtomicBool::new(false)),
            },
            RecvHalf { socket: self },
        )
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(Cmd::RemoveUdp);
    }
}

impl Stream for UdpSocket {
    type Item = UdpPkt;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        self.in_rx.poll_recv(cx)
    }
}

pub struct SendHalf {
    out_tx: Sender<UdpOut>,
    cmd_tx: UnboundedSender<Cmd>,
    kick_pending: Arc<AtomicBool>,
}

impl SendHalf {
    /// Queue a datagram for the core to `udp_sendto`. Fire-and-forget like a
    /// real UDP socket; a saturated queue drops the datagram and reports it,
    /// preserving the caller-side "datagram dropped" diagnostic signal the
    /// old under-lock send path produced on lwIP memory exhaustion.
    pub fn send_to(
        &self,
        data: &[u8],
        src_addr: &SocketAddr,
        dst_addr: &SocketAddr,
    ) -> io::Result<()> {
        let slot = self.try_slot()?;
        self.publish(slot, data.to_vec(), src_addr, dst_addr);
        Ok(())
    }

    /// For session tasks that can suspend, wait for room without dropping
    /// the association or enqueuing a duplicate kick. The caller retains
    /// its own packet until the slot is available. Cancellation before
    /// reservation publishes nothing and takes no space in the queue.
    pub async fn send_to_wait(
        &self,
        data: &[u8],
        src_addr: &SocketAddr,
        dst_addr: &SocketAddr,
    ) -> io::Result<()> {
        let slot = self.out_tx.reserve().await.map_err(|_| Self::closed())?;
        self.publish(slot, data.to_vec(), src_addr, dst_addr);
        Ok(())
    }

    /// Move a complete datagram into the same bounded queue. In particular
    /// synthesized DNS answers already have exactly the required ownership.
    pub fn send_owned(
        &self,
        data: Vec<u8>,
        src_addr: &SocketAddr,
        dst_addr: &SocketAddr,
    ) -> io::Result<()> {
        let slot = self.try_slot()?;
        self.publish(slot, data, src_addr, dst_addr);
        Ok(())
    }

    fn closed() -> io::Error {
        io::Error::other("udp send failed: netstack core gone")
    }

    fn try_slot(&self) -> io::Result<Permit<'_, UdpOut>> {
        self.out_tx.try_reserve().map_err(|err| match err {
            TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
            TrySendError::Closed(_) => Self::closed(),
        })
    }

    fn publish(
        &self,
        slot: Permit<'_, UdpOut>,
        data: Vec<u8>,
        src_addr: &SocketAddr,
        dst_addr: &SocketAddr,
    ) {
        slot.send(UdpOut {
            data,
            src: *src_addr,
            dst: *dst_addr,
        });
        // Publish *after* queuing the packet. The core clears this flag
        // before inspecting the queue, so a racing sender either joins
        // that drain or posts another kick.
        if !self.kick_pending.swap(true, Ordering::AcqRel) {
            let _ = self.cmd_tx.send(Cmd::UdpKick(self.kick_pending.clone()));
        }
    }
}

pub struct RecvHalf {
    pub(crate) socket: Box<UdpSocket>,
}

impl RecvHalf {
    pub async fn recv_from(&mut self) -> io::Result<UdpPkt> {
        match self.socket.next().await {
            Some(pkt) => Ok(pkt),
            None => Err(io::Error::other("recv_from udp socket failed: tx closed")),
        }
    }
}

impl Stream for RecvHalf {
    type Item = UdpPkt;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.socket).poll_next(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_queue_waits_rearms_and_cancels_without_duplicate_delivery() {
        let (out_tx, mut packets) = tokio::sync::mpsc::channel(1);
        let (cmd_tx, mut commands) = tokio::sync::mpsc::unbounded_channel();
        let sender = SendHalf {
            out_tx,
            cmd_tx,
            kick_pending: Arc::new(AtomicBool::new(false)),
        };
        let src = SocketAddr::from(([127, 0, 0, 1], 1234));
        let dst = SocketAddr::from(([127, 0, 0, 2], 5678));
        sender.send_to(&[1], &src, &dst).unwrap();
        assert_eq!(
            sender.send_to(&[2], &src, &dst).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        {
            let mut cancelled = Box::pin(sender.send_to_wait(&[9], &src, &dst));
            assert!(futures::poll!(&mut cancelled).is_pending());
        }
        let mut write = Box::pin(sender.send_to_wait(&[2], &src, &dst));
        assert!(futures::poll!(&mut write).is_pending());
        let Cmd::UdpKick(flag) = commands.try_recv().unwrap() else {
            panic!("missing kick")
        };
        assert!(commands.is_empty());
        flag.store(false, Ordering::Release);
        assert_eq!(packets.try_recv().unwrap().data, [1]);
        write.await.unwrap();
        assert!(matches!(commands.try_recv(), Ok(Cmd::UdpKick(_))));
        let packet = packets.try_recv().unwrap();
        assert_eq!(
            (packet.data.as_slice(), packet.src, packet.dst),
            (&[2][..], src, dst)
        );
        assert!(packets.is_empty() && commands.is_empty());
        drop(packets);
        assert_ne!(
            sender
                .send_to_wait(&[3], &src, &dst)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn burst_posts_one_udp_kick_and_rearms_before_drain() {
        let (out_tx, mut packets) = tokio::sync::mpsc::channel(4);
        let (cmd_tx, mut commands) = tokio::sync::mpsc::unbounded_channel();
        let sender = SendHalf {
            out_tx,
            cmd_tx,
            kick_pending: Arc::new(AtomicBool::new(false)),
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], 1234));
        for i in 0..3 {
            sender.send_to(&[i], &addr, &addr).unwrap();
        }
        let Ok(Cmd::UdpKick(flag)) = commands.try_recv() else {
            panic!("expected first kick");
        };
        assert!(commands.is_empty());
        assert!(flag.swap(false, Ordering::AcqRel));
        let owned = vec![3];
        let address = owned.as_ptr();
        sender.send_owned(owned, &addr, &addr).unwrap();
        assert!(matches!(commands.try_recv(), Ok(Cmd::UdpKick(_))));
        let full = sender.send_to(&[4], &addr, &addr).unwrap_err();
        assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
        assert!(commands.is_empty());
        for i in 0..4 {
            let packet = packets.try_recv().unwrap();
            assert_eq!(packet.data, [i]);
            if i == 3 {
                assert_eq!(packet.data.as_ptr(), address);
            }
        }
    }
}
