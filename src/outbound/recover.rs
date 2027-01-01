//! Bounded recovery for the physical TCP hop to a known proxy. The retry
//! boundary is strictly before TLS, proxy headers and application bytes.
use meow_common::ProxyPacketConn;
use meow_proxy::VlessEncryptionClient;
use meow_proxy::dialer::{DirectDialer, TcpDialer, UdpTarget};
use meow_transport::Stream;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use tokio::{
    sync::Notify,
    time::{Duration, Instant, sleep, timeout_at},
};

const GRACE: Duration = Duration::from_secs(3);
const RECENT_MS: u64 = 120_000;

pub(super) struct TcpRecovery {
    epoch: Instant,
    last_ok: AtomicU64,
    repairing: AtomicBool,
    done: Notify,
    encryption: Option<Arc<VlessEncryptionClient>>,
}

struct Leader<'a>(&'a TcpRecovery);

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        // Cancellation by the outer dial deadline or the controller must
        // never strand the other callers.
        self.0.repairing.store(false, Ordering::Release);
        self.0.done.notify_waiters();
    }
}

impl Default for TcpRecovery {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            last_ok: AtomicU64::new(0),
            repairing: AtomicBool::new(false),
            done: Notify::new(),
            encryption: None,
        }
    }
}

impl TcpRecovery {
    pub(super) fn dialer(encryption: Option<Arc<VlessEncryptionClient>>) -> super::Dialer {
        Arc::new(Self {
            encryption,
            ..Self::default()
        })
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 + 1
    }

    async fn connect<T, F: Future<Output = io::Result<T>>>(
        &self,
        internal: bool,
        mut dial: impl FnMut() -> F,
    ) -> io::Result<T> {
        if internal {
            return dial().await;
        }
        // Healthy connections pay no lock, allocation or extra timer.
        let err = match dial().await {
            Ok(stream) => {
                self.last_ok.store(self.now(), Ordering::Release);
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => err,
            Err(err) => return Err(err),
        };
        let last = self.last_ok.load(Ordering::Acquire);
        if last == 0 || self.now().saturating_sub(last) > RECENT_MS {
            return Err(err);
        }
        // One backoff sequence per node, independent of how many sockets
        // arrived during the outage. Followers still get distinct sockets.
        let wait = self.done.notified();
        let deadline = Instant::now() + GRACE;
        if self.repairing.swap(true, Ordering::AcqRel) {
            if timeout_at(deadline, wait).await.is_err()
                || self.last_ok.load(Ordering::Acquire) == 0
            {
                return Err(err);
            }
            return dial().await;
        }
        let _leader = Leader(self);
        // A restarted server no longer has its in-memory VLESS tickets.
        // Clear only this node's resumption state before any dial can win.
        if let Some(client) = &self.encryption {
            client.forget_ticket();
        }
        for delay in [60, 120, 240, 480, 750, 800, 400] {
            if timeout_at(deadline, sleep(Duration::from_millis(delay)))
                .await
                .is_err()
                || Instant::now() >= deadline
            {
                break;
            }
            match timeout_at(deadline, dial()).await {
                Ok(Ok(stream)) => {
                    self.last_ok.store(self.now(), Ordering::Release);
                    return Ok(stream);
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        // A permanently unavailable node should fail fast after this window.
        let _ = self
            .last_ok
            .compare_exchange(last, 0, Ordering::AcqRel, Ordering::Acquire);
        Err(err)
    }
}

#[async_trait::async_trait]
impl TcpDialer for TcpRecovery {
    async fn dial(&self, host: &str, port: u16, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.connect(internal, || DirectDialer.dial(host, port, internal))
            .await
    }

    async fn dial_addr(&self, addr: SocketAddr, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.connect(internal, || DirectDialer.dial_addr(addr, internal))
            .await
    }

    async fn dial_udp_conn(
        &self,
        remote: UdpTarget,
        internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        DirectDialer.dial_udp_conn(remote, internal).await
    }

    fn supports_udp(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    #[tokio::test]
    async fn only_warm_refused_user_tcp_is_retried() {
        let node = TcpRecovery::default();
        let mut calls = 0;
        let mut refused = || {
            calls += 1;
            ready(Err::<(), _>(io::ErrorKind::ConnectionRefused.into()))
        };
        node.connect(false, &mut refused).await.unwrap_err();
        node.connect(false, || ready(Ok(()))).await.unwrap();
        node.connect(true, &mut refused).await.unwrap_err();
        assert_eq!(calls, 2);
        node.connect(false, || {
            calls += 1;
            ready(Err::<(), _>(io::ErrorKind::PermissionDenied.into()))
        })
        .await
        .unwrap_err();
        assert_eq!(calls, 3);
        let recovered = node
            .connect(false, || {
                calls += 1;
                ready(if calls == 4 {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(5)
                })
            })
            .await
            .unwrap();
        assert_eq!((calls, recovered), (5, 5));
    }

    #[tokio::test]
    async fn cancellation_does_not_strand_the_followers() {
        let node = TcpRecovery::default();
        node.connect(false, || ready(Ok(()))).await.unwrap();
        let first = node.connect(false, || {
            ready(Err::<(), _>(io::ErrorKind::ConnectionRefused.into()))
        });
        let mut first = Box::pin(first);
        assert!(futures::poll!(&mut first).is_pending());
        let mut times = 0;
        let next = node.connect(false, || {
            times += 1;
            ready(if times == 1 {
                Err(io::ErrorKind::ConnectionRefused.into())
            } else {
                Ok(9)
            })
        });
        tokio::pin!(next);
        assert!(futures::poll!(&mut next).is_pending());
        drop(first);
        assert_eq!(next.await.unwrap(), 9);
        assert!(!node.repairing.load(Ordering::Acquire));
    }
}
