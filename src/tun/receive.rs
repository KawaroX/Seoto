//! Darwin utun ingress. Stay on the normal single-frame read for sparse
//! traffic. A burst can use the unoccupied tail of the existing lwIP page.
use std::{io, os::fd::RawFd};

const MAX: usize = 8;
const PREFIX: usize = 4;

// Darwin bsd/sys/socket_private.h: msghdr_x is an ordinary msghdr followed
// by the actual number of bytes received, including the utun prefix.
#[repr(C)]
struct Message {
    header: libc::msghdr,
    len: libc::size_t,
}

unsafe extern "C" {
    fn recvmsg_x(
        fd: libc::c_int,
        messages: *mut Message,
        count: libc::c_uint,
        flags: libc::c_int,
    ) -> libc::ssize_t;
}

#[derive(Default)]
pub struct Batch {
    lengths: [usize; MAX],
    count: usize,
}

impl Batch {
    pub fn lengths(&self) -> &[usize] {
        &self.lengths[..self.count]
    }
}

pub struct Reader {
    // Zero disables batching. One and two are consecutive single reads,
    // then four/eight slots while the receive queue remains busy.
    width: usize,
}

impl Reader {
    pub fn new(enabled: bool) -> Self {
        Self {
            width: usize::from(enabled),
        }
    }

    /// Both operations must use the same nonblocking socket. The single
    /// reader returns zero for a discarded frame and UnexpectedEof on EOF.
    pub fn read(
        &mut self,
        fd: RawFd,
        page: &mut [u8],
        mtu: usize,
        single: impl FnOnce(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<Batch> {
        if mtu == 0 || page.len() < mtu {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let slots = self.width.min(page.len() / mtu);
        if self.width >= 4 && slots >= 2 {
            match burst(fd, page, mtu, slots) {
                Ok((out, n)) if n > 0 => {
                    if n == slots {
                        self.width = (self.width * 2).min(MAX);
                    } else if n * 2 < slots {
                        self.width /= 2;
                    }
                    return Ok(out);
                }
                // No packet was consumed. Check EOF or readiness through
                // the ordinary receiver, or fall back on an older kernel.
                Ok(_) => self.width = 1,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(
                            libc::ENOSYS
                                | libc::ENOTSUP
                                | libc::EOPNOTSUPP
                                | libc::EPROTONOSUPPORT
                                | libc::EINVAL
                        )
                    ) =>
                {
                    self.width = 0
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::WouldBlock {
                        self.width = 1;
                    }
                    return Err(e);
                }
            }
        }
        let n = match single(&mut page[..mtu]) {
            Ok(n) if n <= mtu => n,
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) => {
                if self.width != 0 && e.kind() == io::ErrorKind::WouldBlock {
                    self.width = 1;
                }
                return Err(e);
            }
        };
        self.width = (self.width * 2).min(MAX);
        let mut out = Batch::default();
        if n != 0 {
            out.lengths[0] = n;
            out.count = 1;
        }
        Ok(out)
    }
}

// Darwin can report a truncated datagram at iovec capacity without
// MSG_TRUNC. The last byte detects overflow without reducing the MTU.
fn packet_iov(
    family: &mut [u8; PREFIX],
    payload: &mut [u8],
    overflow: &mut u8,
) -> [libc::iovec; 3] {
    [
        libc::iovec {
            iov_base: family.as_mut_ptr().cast(),
            iov_len: PREFIX,
        },
        libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        },
        libc::iovec {
            iov_base: (&raw mut *overflow).cast(),
            iov_len: 1,
        },
    ]
}

fn packet_len(family: [u8; PREFIX], wire_len: usize, payload: &[u8]) -> usize {
    if wire_len <= PREFIX || wire_len > payload.len() + PREFIX {
        return 0;
    }
    // Darwin includes a big-endian family in each utun frame. Never pass
    // a mismatched or unrecognized frame to lwIP, even in mixed batches.
    let af = u32::from_be_bytes(family);
    match payload[0] >> 4 {
        4 if af == libc::AF_INET as u32 => wire_len - PREFIX,
        6 if af == libc::AF_INET6 as u32 => wire_len - PREFIX,
        _ => 0,
    }
}

pub fn single(fd: RawFd, payload: &mut [u8]) -> io::Result<usize> {
    let mut family = [0u8; PREFIX];
    let mut overflow = 0;
    let iov = packet_iov(&mut family, payload, &mut overflow);
    // SAFETY: these three disjoint writable buffers outlive the readv.
    let n = unsafe { libc::readv(fd, iov.as_ptr(), iov.len() as _) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(packet_len(family, n as usize, payload))
}

// Keep syscall descriptors off the single-packet path and out of the
// suspended async reader. Pointers never survive a call or cross an await.
#[inline(never)]
fn burst(fd: RawFd, page: &mut [u8], mtu: usize, slots: usize) -> io::Result<(Batch, usize)> {
    debug_assert!((2..=MAX).contains(&slots) && slots * mtu <= page.len());
    let mut families = [[0u8; PREFIX]; MAX];
    let mut overflow = [0u8; MAX];
    // SAFETY: zero is a valid empty msghdr (all pointers null) and iovec.
    // Only the initialized prefix of the arrays is passed to the kernel.
    let mut messages: [Message; MAX] = unsafe { std::mem::zeroed() };
    let mut vecs: [[libc::iovec; 3]; MAX] = unsafe { std::mem::zeroed() };
    for (i, payload) in page.chunks_exact_mut(mtu).take(slots).enumerate() {
        vecs[i] = packet_iov(&mut families[i], payload, &mut overflow[i]);
        messages[i].header.msg_iov = vecs[i].as_mut_ptr();
        messages[i].header.msg_iovlen = vecs[i].len() as _;
    }
    // SAFETY: each message refers to its own set of nonoverlapping
    // writable slices. All arrays stay live and fixed during this syscall.
    let got = unsafe { recvmsg_x(fd, messages.as_mut_ptr(), slots as _, 0) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = got as usize;
    if n > slots {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut out = Batch::default();
    let mut offset = 0;
    for i in 0..n {
        let frame = &messages[i];
        let start = i * mtu;
        let len = packet_len(families[i], frame.len, &page[start..start + mtu]);
        if len == 0 || frame.header.msg_flags & libc::MSG_TRUNC != 0 {
            continue;
        }
        // Pack only when an earlier packet left a gap. Full MTU packets
        // stay in place. Small packets never pin a whole MTU in the queue.
        if start != offset {
            page.copy_within(start..start + len, offset);
        }
        out.lengths[out.count] = len;
        out.count += 1;
        offset += len;
    }
    Ok((out, n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, os::fd::AsRawFd};

    #[test]
    fn single_read_discards_bad_frames_without_losing_the_following_packet() {
        use std::os::unix::net::UnixDatagram;

        const MTU: usize = 1280;
        let family = (libc::AF_INET as u32).to_be_bytes();
        let other = (libc::AF_INET6 as u32).to_be_bytes();
        let (tx, rx) = UnixDatagram::pair().unwrap();
        tx.set_nonblocking(true).unwrap();
        rx.set_nonblocking(true).unwrap();
        let fd = rx.as_raw_fd();
        for enabled in [false, true] {
            // With one MTU left on a page, even a busy reader must use readv.
            let mut reader = Reader::new(enabled);
            let mut page = [0xa5; MTU + 1];
            for bad in [
                family[..3].to_vec(),
                family.to_vec(),
                [other.as_slice(), &[0x45; 64]].concat(),
                [family.as_slice(), &[0x60; 64]].concat(),
                [family.as_slice(), &[0x45; MTU + 1]].concat(),
                [family.as_slice(), &[0x45; MTU + 64]].concat(),
            ] {
                let mut good = vec![0x45; MTU + PREFIX];
                good[..PREFIX].copy_from_slice(&family);
                good[PREFIX + 1] = 0x31;
                let mut read = || reader.read(fd, &mut page[..MTU], MTU, |buf| single(fd, buf));
                tx.send(&bad).unwrap();
                assert!(read().unwrap().lengths().is_empty());
                tx.send(&good).unwrap();
                assert_eq!(read().unwrap().lengths(), &[MTU]);
                assert_eq!(&page[..MTU], &good[PREFIX..]);
                assert_eq!(page[MTU], 0xa5);
            }
            let drained = reader.read(fd, &mut page[..MTU], MTU, |buf| single(fd, buf));
            assert!(matches!(drained, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
            assert_eq!(reader.width, usize::from(enabled));
        }
    }

    #[test]
    fn single_read_reports_real_eof_instead_of_an_empty_batch() {
        use std::os::unix::net::UnixStream;

        let (tx, rx) = UnixStream::pair().unwrap();
        drop(tx);
        let fd = rx.as_raw_fd();
        let mut page = [0u8; 1500];
        let eof = Reader::new(true).read(fd, &mut page, 1500, |buf| single(fd, buf));
        assert!(matches!(eof, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));
    }

    #[test]
    fn sparse_traffic_never_waits_for_a_second_packet() {
        for enabled in [true, false] {
            let mut reader = Reader::new(enabled);
            let mut page = [0; 8192];
            for _ in 0..10 {
                let batch = reader
                    .read(-1, &mut page, 1500, |buf| {
                        assert_eq!(buf.len(), 1500);
                        buf[0] = 0x45;
                        Ok(60)
                    })
                    .unwrap();
                assert_eq!(batch.lengths(), &[60]);
                let empty = reader.read(-1, &mut page, 1500, |_| {
                    Err(io::ErrorKind::WouldBlock.into())
                });
                assert!(matches!(empty, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
                assert_eq!(reader.width, usize::from(enabled));
            }
        }
    }

    #[test]
    fn batched_reads_skip_malformed_frames_and_preserve_the_next_packet() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        let family = (libc::AF_INET as u32).to_be_bytes();
        let mut sent = Vec::new();
        for (i, len) in [61usize, 0, 1280, 89, 80, 1500, 43, 92]
            .into_iter()
            .enumerate()
        {
            let mut frame = family.to_vec();
            if matches!(i, 3 | 7) {
                frame = (libc::AF_INET6 as u32).to_be_bytes().to_vec();
            }
            frame.resize(len + PREFIX, i as u8);
            if len > 0 {
                frame[PREFIX] = if matches!(i, 4 | 7) { 0x60 } else { 0x45 };
            }
            if matches!(i, 0 | 2 | 6 | 7) {
                sent.push(frame[PREFIX..].to_vec());
            }
            tx.send(&frame).unwrap();
        }
        let mut packets = Vec::new();
        let mut left = 8;
        let mut page = [0; 16 * 1024];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while left > 0 {
            assert!(std::time::Instant::now() < deadline);
            let (batch, got) = match burst(rx.as_raw_fd(), &mut page, 1280, MAX) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::yield_now();
                    continue;
                }
                result => result.unwrap(),
            };
            left -= got;
            let mut offset = 0;
            for &len in batch.lengths() {
                packets.push(page[offset..offset + len].to_vec());
                offset += len;
            }
        }
        assert_eq!(sent, packets);
    }
}
