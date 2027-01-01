//! TUIC v5 permits Packet and Authenticate to arrive concurrently. The
//! only application bytes consumed before authentication are command
//! prefixes and the authentication frame. No forwarding state exists yet.
use super::{Connection, RecvStream, Settings, SmolStr, proto};
use anyhow::{Result, ensure};
use std::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, ReadBuf},
    time::timeout,
};

pub(super) const MAX_COMMANDS: usize = 128;
const MAX_COMMAND: usize = 65535 + 269;

pub(super) struct Command<S = RecvStream> {
    stream: S,
    prefix: [u8; 2],
    read: usize,
}

impl<S> Command<S> {
    pub(super) fn new(stream: S) -> Self {
        Self {
            stream,
            prefix: [0; 2],
            read: 0,
        }
    }
}

// A partial stream can never hold up an independent authentication stream.
// Preserve even a single byte across accept_uni and select cancellation.
fn locate<S: AsyncRead + Unpin>(
    pending: &mut [Command<S>],
    cx: &mut Context<'_>,
) -> Poll<Result<usize>> {
    for (index, item) in pending.iter_mut().enumerate() {
        while item.read < 2 {
            let mut buf = ReadBuf::new(&mut item.prefix[item.read..]);
            match Pin::new(&mut item.stream).poll_read(cx, &mut buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                    return Poll::Ready(Err(anyhow::anyhow!("short TUIC command")));
                }
                Poll::Ready(Ok(())) => item.read += buf.filled().len(),
            }
        }
        if item.read == 2 {
            match item.prefix {
                [proto::VERSION, proto::CMD_AUTHENTICATE] => return Poll::Ready(Ok(index)),
                [
                    proto::VERSION,
                    proto::CMD_PACKET | proto::CMD_DISSOCIATE | proto::CMD_HEARTBEAT,
                ] => {}
                _ => return Poll::Ready(Err(anyhow::anyhow!("invalid TUIC command"))),
            }
        }
    }
    Poll::Pending
}

impl Command {
    pub(super) fn seq(&self) -> u64 {
        self.stream.id().index()
    }

    pub(super) async fn finish(mut self) -> (u64, Option<Vec<u8>>) {
        let seq = self.seq();
        let data = timeout(
            Duration::from_secs(15),
            self.stream.read_to_end(MAX_COMMAND - self.read),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|mut data| {
            if self.read != 0 {
                data.splice(..0, self.prefix[..self.read].iter().copied());
            }
            data
        });
        (seq, data)
    }
}

pub(super) async fn authenticate(
    conn: &Connection,
    settings: &Settings,
) -> Result<(SmolStr, Vec<Command>)> {
    let mut pending = vec![Command::new(conn.accept_uni().await?)];
    let mut auth = loop {
        let can_accept = pending.len() < MAX_COMMANDS;
        tokio::select! {
            biased;
            index = poll_fn(|cx| locate(&mut pending, cx)) => break pending.remove(index?).stream,
            next = conn.accept_uni(), if can_accept => pending.push(Command::new(next?)),
        }
    };
    let mut bytes = [0u8; 50];
    auth.read_exact(&mut bytes[2..]).await?;
    let id: &[u8; 16] = bytes[2..18].try_into()?;
    let index = settings
        .users
        .binary_search_by_key(id, |user| user.0)
        .map_err(|_| anyhow::anyhow!("invalid TUIC credentials"))?;
    let mut expected = [0u8; 32];
    conn.export_keying_material(&mut expected, id, settings.users[index].1.as_bytes())
        .map_err(|_| anyhow::anyhow!("TUIC exporter unavailable"))?;
    ensure!(
        bool::from(expected.ct_eq(&bytes[18..])),
        "invalid TUIC credentials"
    );
    // A canonical name is needed solely for IN-USER routing.
    let mut name = String::with_capacity(36);
    for (i, byte) in id.iter().enumerate() {
        use std::fmt::Write;
        if matches!(i, 4 | 6 | 8 | 10) {
            name.push('-');
        }
        write!(name, "{byte:02x}")?;
    }
    Ok((name.into(), pending))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn auth_can_follow_partial_and_complete_commands_without_consuming_payload() {
        let (mut a, first) = duplex(32);
        let (mut b, second) = duplex(32);
        let (mut c, third) = duplex(32);
        let mut waiting = [
            Command::new(first),
            Command::new(second),
            Command::new(third),
        ];
        a.write_all(&[proto::VERSION]).await.unwrap();
        b.write_all(&[proto::VERSION, proto::CMD_PACKET, 4, 3, 2])
            .await
            .unwrap();
        c.write_all(&[proto::VERSION]).await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(locate(&mut waiting, &mut cx).is_pending());
        assert_eq!(waiting.each_ref().map(|x| x.read), [1, 2, 1]);
        c.write_all(&[proto::CMD_AUTHENTICATE, 7]).await.unwrap();
        assert_eq!(poll_fn(|cx| locate(&mut waiting, cx)).await.unwrap(), 2);
        assert_eq!(waiting[2].stream.read_u8().await.unwrap(), 7);
        assert_eq!(waiting[1].stream.read_u8().await.unwrap(), 4);
        a.write_all(&[proto::CMD_HEARTBEAT]).await.unwrap();
        assert_eq!(
            waiting[0].stream.read_u8().await.unwrap(),
            proto::CMD_HEARTBEAT
        );
    }

    #[tokio::test]
    async fn invalid_or_truncated_preface_never_authorizes_a_command() {
        for bytes in [
            &[proto::VERSION][..],
            &[0, proto::CMD_AUTHENTICATE],
            &[proto::VERSION, 0xff],
        ] {
            let mut waiting = [Command::new(bytes)];
            assert!(poll_fn(|cx| locate(&mut waiting, cx)).await.is_err());
        }
    }
}
