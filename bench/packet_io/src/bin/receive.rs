//! macOS loopback surrogate for utun ingress. Run as receive [groups] [rounds].
//! Each group is preloaded, then drained to WouldBlock. Time only the reader,
//! page accounting and empty read, excluding sends and byte verification.
use std::{
    env, io,
    mem::{MaybeUninit, size_of},
    net::{Ipv4Addr, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
#[path = "../../../../src/tun/receive.rs"]
mod receive;

const PAGE: usize = 16 * 1024;
const MTU: usize = 1500;
const MAX_BURST: usize = 16;
const FAMILY: [u8; 4] = (libc::AF_INET as u32).to_be_bytes();
const PATTERNS: &[(&str, &[usize])] = &[
    ("small", &[64]),
    ("medium", &[1200]),
    ("mtu", &[MTU]),
    ("mixed", &[64, MTU, 512, 1200, 40, 1472, 128, 900]),
];

fn pair() -> io::Result<(UdpSocket, UdpSocket)> {
    let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    tx.connect(rx.local_addr()?)?;
    rx.connect(tx.local_addr()?)?;
    rx.set_nonblocking(true)?;
    // Allow room for mbuf accounting as well as a full burst. Only change
    // this private receiving socket, never a system buffer default.
    let desired = (4 * MAX_BURST * (MTU + FAMILY.len())) as libc::c_int;
    let mut actual: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the descriptor is live and both option buffers are c_int.
    unsafe {
        if libc::getsockopt(
            rx.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw mut actual).cast(),
            &mut len,
        ) < 0
            || (actual < desired
                && libc::setsockopt(
                    rx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const desired).cast(),
                    len,
                ) < 0)
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((tx, rx))
}

// Darwin loopback delivery may still be pending when send returns. FIONREAD
// reports queued socket bytes (as opposed to SO_NREAD's first datagram).
fn wait_queued(fd: RawFd, expected: usize) -> io::Result<usize> {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let mut bytes: libc::c_int = 0;
        // SAFETY: FIONREAD writes a single c_int to the supplied pointer.
        if unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut bytes) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if bytes as usize >= expected {
            return Ok(bytes as usize);
        }
        assert!(
            Instant::now() < deadline,
            "only {bytes} of {expected} socket bytes ready"
        );
        std::thread::yield_now();
    }
}

// A real IPv4 + UDP header with an optional (zero) IPv4 UDP checksum.
// Changing the sequence in the payload does not invalidate the IP checksum.
fn frame(size: usize) -> Vec<u8> {
    assert!((36..=MTU).contains(&size));
    let mut wire = vec![0; 4 + size];
    wire[..4].copy_from_slice(&FAMILY);
    let ip = &mut wire[4..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    ip[8..10].copy_from_slice(&[64, 17]);
    ip[12..20].copy_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
    let mut checksum: u32 = ip[..20]
        .chunks_exact(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]) as u32)
        .sum();
    while checksum > 0xffff {
        checksum = (checksum & 0xffff) + (checksum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
    ip[20..24].copy_from_slice(&[0x45, 0x67, 0x89, 0xab]);
    ip[24..26].copy_from_slice(&((size - 20) as u16).to_be_bytes());
    for (i, byte) in ip[36..].iter_mut().enumerate() {
        *byte = (i ^ size) as u8;
    }
    wire
}

// Count UNIX syscalls in this single-threaded process, including a possible
// recvmsg_x fallback not visible from the number of calls to Reader::read.
fn unix_calls(pid: libc::pid_t) -> io::Result<u32> {
    let mut info = MaybeUninit::<libc::proc_taskinfo>::uninit();
    let len = size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo initializes the whole structure on a full return.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            len,
        )
    };
    if n != len {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { info.assume_init() }.pti_syscalls_unix as u32)
}

#[derive(Default)]
struct Sample {
    time: Duration,
    calls: usize,
    readv: usize,
    syscalls: usize,
    max_batch: usize,
    bytes: usize,
}

fn sample(
    tx: &UdpSocket,
    rx: &UdpSocket,
    enabled: bool,
    sizes: &[usize],
    burst: usize,
    groups: usize,
) -> io::Result<Sample> {
    let fd = rx.as_raw_fd();
    let mut reader = receive::Reader::new(enabled);
    let mut page = [0u8; PAGE];
    let mut offset = 0;
    let mut lengths = [0usize; MAX_BURST];
    let mut frames: Vec<_> = sizes
        .iter()
        .copied()
        .cycle()
        .take(burst.max(sizes.len()))
        .map(frame)
        .collect();
    let mut sample = Sample::default();
    let pid = std::process::id() as libc::pid_t;
    let initial = unix_calls(pid)?;
    let overhead = unix_calls(pid)?.wrapping_sub(initial);
    // Some systems include a sockaddr per datagram in the queue size.
    let probe = &frames[0];
    assert_eq!(tx.send(probe)?, probe.len());
    let extra = wait_queued(fd, probe.len())? - probe.len();
    assert_eq!(rx.recv(&mut page)?, probe.len());
    assert_eq!(&page[..probe.len()], probe);
    for group in 0..groups {
        let base = (group * burst) % frames.len();
        let outgoing = &mut frames[base..base + burst];
        for (i, wire) in outgoing.iter_mut().enumerate() {
            wire[32..40].copy_from_slice(&((group * burst + i) as u64).to_be_bytes());
            assert_eq!(tx.send(wire)?, wire.len());
        }

        let wanted = outgoing.iter().map(|wire| wire.len() + extra).sum();
        assert_eq!(wait_queued(fd, wanted)?, wanted);
        let start = unix_calls(pid)?;
        let mut count = 0;
        let mut empty = false;
        while !empty {
            // As with the live stack, tail space survives a readiness gap.
            if PAGE - offset < MTU {
                offset = 0;
            }
            let first = count;
            let first_byte = offset;
            let tick = Instant::now();
            while PAGE - offset >= MTU {
                sample.calls += 1;
                let batch = match reader.read(fd, &mut page[offset..], MTU, |buf| {
                    sample.readv += 1;
                    receive::single(fd, buf)
                }) {
                    Ok(batch) => batch,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        empty = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let lens = batch.lengths();
                assert!(
                    !lens.is_empty() && count + lens.len() <= burst,
                    "invalid packet count"
                );
                sample.max_batch = sample.max_batch.max(lens.len());
                lengths[count..count + lens.len()].copy_from_slice(lens);
                count += lens.len();
                offset += lens.iter().sum::<usize>();
            }
            sample.time += tick.elapsed();

            // Verify before recycling the same page, outside the timed region.
            let mut pos = first_byte;
            for i in first..count {
                let expected = &outgoing[i][4..];
                assert_eq!(
                    lengths[i],
                    expected.len(),
                    "wrong size in group {group}, frame {i}"
                );
                assert!(
                    page[pos..pos + lengths[i]] == *expected,
                    "bad data in group {group}, frame {i}"
                );
                pos += lengths[i];
            }
            sample.bytes += pos - first_byte;
        }
        sample.syscalls += unix_calls(pid)?.wrapping_sub(start).wrapping_sub(overhead) as usize;
        assert_eq!(count, burst, "datagram loss in group {group}");
    }

    assert!(sample.syscalls >= sample.calls, "missing receive syscalls");
    if !enabled {
        assert_eq!(
            sample.syscalls,
            groups * (burst + 1),
            "unexpected baseline syscall overhead"
        );
    }
    Ok(sample)
}

fn main() -> io::Result<()> {
    let args: Vec<usize> = env::args()
        .skip(1)
        .map(|s| s.parse().expect("expected positive integer"))
        .collect();
    let groups = args.first().copied().unwrap_or(512);
    let rounds = args.get(1).copied().unwrap_or(6);
    assert!(
        args.len() <= 2 && (1..=100_000).contains(&groups) && (1..=100).contains(&rounds),
        "usage: receive [groups: 1..100000] [rounds: 1..100]"
    );
    let (tx, rx) = pair()?;
    println!(
        r#"{{"loopback":true,"tun":false,"mtu":{MTU},"page":{PAGE},"groups":{groups},"rounds":{rounds},"rows":["#
    );
    let mut comma = "";
    for (index, (label, sizes)) in PATTERNS.iter().enumerate() {
        for (kind, burst) in [1, 8, MAX_BURST].into_iter().enumerate() {
            for enabled in [false, true] {
                sample(&tx, &rx, enabled, sizes, burst, 8)?;
            }
            for round in 0..rounds {
                let first = (round + index + kind) % 2 != 0;
                for enabled in [first, !first] {
                    let s = sample(&tx, &rx, enabled, sizes, burst, groups)?;
                    let packets = burst * groups;
                    let ns = s.time.as_nanos();
                    println!(
                        concat!(
                            "{}{{\"pattern\":\"{}\",\"burst\":{},\"round\":{},\"first\":{},",
                            "\"enabled\":{},\"packets\":{},\"bytes\":{},\"read_calls\":{},",
                            "\"would_block\":{},\"syscalls\":{},\"readv\":{},\"recvmsg_x\":{},",
                            "\"max_batch\":{},\"read_ns\":{},\"ns_per_packet\":{:.2}}}"
                        ),
                        comma,
                        label,
                        burst,
                        round + 1,
                        enabled == first,
                        enabled,
                        packets,
                        s.bytes,
                        s.calls,
                        groups,
                        s.syscalls,
                        s.readv,
                        s.syscalls - s.readv,
                        s.max_batch,
                        ns,
                        ns as f64 / packets as f64
                    );
                    comma = ",";
                }
            }
        }
    }
    println!("]}}");
    Ok(())
}
