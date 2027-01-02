#!/usr/bin/env python3
"""Local macOS comparison. Example: python3 scripts/bench.py --rounds 3

Fresh processes, no real profiles. Loopback only, IP targets, synthetic rules,
DIRECT forwarding, no external DNS, TUN, system proxy changes or remote nodes.
Measures child CPU and memory, not whole-system energy. A short period with
zero wakeups does not imply zero power. Rates include local TCP overhead.
"""
import argparse
import ctypes
import json
import math
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

LOOPBACK = "127.0.0.1"
MIHOMO = "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
MIB = 1024 * 1024
BLOCK = bytes(range(256)) * 4096
PROTO = ("http", "socks5")
CLOCK = time.perf_counter
TIMEOUT = 8
LOG_LEVEL = "warning"


class Usage(ctypes.Structure):
    # Darwin sys/resource.h rusage_info_v0. CPU counters are Mach ticks.
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [
        (key, ctypes.c_uint64) for key in (
            "user", "system", "pkg_wakeups", "intr_wakeups", "pageins",
            "wired", "rss", "footprint", "start", "exit",
        )
    ]


class UsageV6(Usage):
    # Darwin sys/resource.h, rusage_info_v6. Keep the original byte offsets
    # and the full tail even on machines with no separate P counters.
    _fields_ = [
        ('to_instructions', ctypes.c_uint64 * 19),
        ('instructions', ctypes.c_uint64), ('cycles', ctypes.c_uint64),
        ('to_ptime', ctypes.c_uint64 * 5),
        ('user_ptime', ctypes.c_uint64), ('system_ptime', ctypes.c_uint64),
        ('pinstructions', ctypes.c_uint64), ('pcycles', ctypes.c_uint64),
        ('energy_nj', ctypes.c_uint64), ('penergy_nj', ctypes.c_uint64),
        ('tail', ctypes.c_uint64 * 14),
    ]


def energy_mj(before, after):
    if not getattr(after, 'energy_nj', 0) or after.energy_nj < before.energy_nj:
        return None
    return (after.energy_nj - before.energy_nj) / 1e6


def sampler(pid):
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    timebase = (ctypes.c_uint32 * 2)()
    if ctypes.CDLL(None).mach_timebase_info(timebase):
        raise RuntimeError("mach_timebase_info failed")
    tick_ms = timebase[0] / timebase[1] / 1e6

    def read():
        u = UsageV6()
        if lib.proc_pid_rusage(pid, 6, ctypes.byref(u)) != 0:
            u = Usage()
            if lib.proc_pid_rusage(pid, 0, ctypes.byref(u)) != 0:
                raise OSError(ctypes.get_errno(), "proc_pid_rusage failed")
        u.cpu_ms = (u.user + u.system) * tick_ms
        return u

    read.pid = pid
    return read


def rules():
    yield from (f"DOMAIN-SUFFIX,s{i}.seoto.test,REJECT" for i in range(2900))
    yield from (f"DOMAIN,d{i}.seoto.test,REJECT" for i in range(160))
    yield from (f"DOMAIN-KEYWORD,keyword{i},REJECT" for i in range(100))
    yield from (f"IP-CIDR,10.{i // 256}.{i % 256}.0/24,REJECT,no-resolve" for i in range(400))
    yield "IP-CIDR,127.0.0.1/32,DIRECT,no-resolve"
    yield "MATCH,REJECT"


def configuration(port):
    return f"""mixed-port: {port}
mode: rule
allow-lan: false
bind-address: 127.0.0.1
ipv6: false
log-level: {LOG_LEVEL}
dns:
  enable: false
rules:
""" + "".join(f"  - {rule}\n" for rule in rules())


@contextmanager
def core(name, binary, *, profile=configuration, workers=None):
    if workers is not None and (name not in ("seoto", "previous") or
                                type(workers) is not int or not 1 <= workers <= 64):
        raise ValueError("workers must be 1..64 and only applies to Seoto binaries")
    with tempfile.TemporaryDirectory(prefix="seoto-bench-") as root, tempfile.TemporaryFile() as log:
        for attempt in range(32):
            with socket.socket() as reservation, socket.socket(type=socket.SOCK_DGRAM) as udp:
                reservation.bind((LOOPBACK, 0))
                address = reservation.getsockname()
                try:
                    udp.bind(address)
                except OSError as exc:
                    import errno
                    if exc.errno != errno.EADDRINUSE or attempt == 31:
                        raise
                    continue
                config = Path(root) / "config.yaml"
                config.write_text(profile(address[1]))
                break
        args = [str(binary), "-f", str(config)]
        if workers is not None:
            args += ["--workers", str(workers)]
        if name in ("mihomo", "meow"):
            args += ["-d", root]
        child = subprocess.Popen(args, cwd=root, env={"HOME": root, "PATH": "/usr/bin:/bin"},
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = CLOCK() + TIMEOUT
            while child.poll() is None and CLOCK() < deadline:
                try:
                    with socket.create_connection(address, timeout=.25):
                        break
                except ConnectionRefusedError:
                    time.sleep(.025)
            else:
                raise RuntimeError(f"{name} did not start, status {child.returncode}")
            # The socket can be visible before the core has published the route table.
            time.sleep(.5)
            yield address, sampler(child.pid)
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace")[-1500:], file=sys.stderr)
            raise
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def receive(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError("unexpected EOF")
        data.extend(part)
    return bytes(data)


def handshake(client, protocol, dest, *, mark=None):
    if protocol == "http":
        authority = f"{LOOPBACK}:{dest}"
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        response = bytearray()
        while not response.endswith(b"\r\n\r\n"):
            packet = client.recv(4096)
            if not packet or len(response) > 16384:
                raise ValueError("invalid CONNECT reply")
            response.extend(packet)
        if response.split()[1] != b"200":
            raise RuntimeError(f"CONNECT failed: {response.splitlines()[0]!r}")
    else:
        client.sendall(b"\x05\x01\x00")
        if receive(client, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 greeting failed")
        if mark is not None:
            mark("greeting")
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", dest))
        response = receive(client, 4)
        if response[:3] != b"\x05\x00\x00":
            raise RuntimeError(f"SOCKS5 failed: {response!r}")
        size = receive(client, 1)[0] if response[3] == 3 else {1: 4, 4: 16}[response[3]]
        receive(client, size + 2)


def ping(client, origin, sent=False, *, mark=None):
    if not sent:
        client.sendall(b"ping")
    if receive(origin, 4) != b"ping":
        raise ValueError("incorrect upstream payload")
    if mark is not None:
        mark("upload")
    origin.sendall(b"pong")
    if receive(client, 4) != b"pong":
        raise ValueError("incorrect downstream payload")


@contextmanager
def tunnel(addr, server, protocol, *, mark=None):
    # The listening socket's backlog handles the TCP handshake. Accept here
    # instead of keeping a Python thread or coroutine per idle connection.
    with socket.socket() as client:
        client.settimeout(TIMEOUT)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.connect(addr)
        if mark is not None:
            mark("connect")
        handshake(client, protocol, server.getsockname()[1], mark=mark)
        if mark is not None:
            mark("handshake")
        # Some cores defer dialing until the client sends its first bytes.
        client.sendall(b"ping")
        with server.accept()[0] as origin:
            if mark is not None:
                mark("accept")
            origin.settimeout(TIMEOUT)
            origin.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            ping(client, origin, sent=True, mark=mark)
            yield client, origin


def send_stream(origin, size):
    if receive(origin, 1) != b"!":
        raise ValueError("incorrect stream trigger")
    for _ in range(size):
        origin.sendall(BLOCK)


def download(client, origin, size, worker, check):
    # One continuous downstream flow. Check the complete stream using zlib
    # and reuse one receive buffer; no application-level per-block round trip.
    buf = memoryview(bytearray(MIB))
    left = size * MIB
    checksum = 0
    sender = worker.submit(send_stream, origin, size)
    start = CLOCK()
    client.sendall(b"!")
    while left:
        n = client.recv_into(buf, min(left, len(buf)))
        if not n:
            raise EOFError("truncated download")
        checksum = zlib.crc32(buf[:n], checksum)
        left -= n
    duration = CLOCK() - start
    sender.result(timeout=TIMEOUT)
    if checksum != check:
        raise ValueError("corrupted download")
    return size / duration


def checksum(size):
    crc = 0
    for _ in range(size):
        crc = zlib.crc32(BLOCK, crc)
    return crc


def warmup(addr, server, worker):
    server.bind((LOOPBACK, 0))
    server.listen()
    server.settimeout(TIMEOUT)
    for proto in PROTO:
        for _ in range(8):
            with tunnel(addr, server, proto):
                pass
        with tunnel(addr, server, proto) as pair:
            download(*pair, 4, worker, checksum(4))


def idle_window(binaries, seconds):
    """Sample the same undisturbed interval for all warmed child processes."""
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=1) as worker:
        readers = {}
        for name, path in binaries.items():
            addr, read = stack.enter_context(core(name, path))
            with socket.socket() as server:
                warmup(addr, server, worker)
            readers[name] = read
        time.sleep(2)
        before = {name: read() for name, read in readers.items()}
        start = CLOCK()
        time.sleep(seconds)
        after = {name: read() for name, read in readers.items()}
        elapsed = CLOCK() - start
        counts = {}
        for name in readers:
            a, b = before[name], after[name]
            if a.start != b.start or b.intr_wakeups < a.intr_wakeups:
                raise RuntimeError(f"{name}: invalid wakeup counter sample")
            counts[name] = b.intr_wakeups - a.intr_wakeups
        return {"seconds": elapsed, "interrupt_wakeups": counts,
                "interrupt_wakeups_per_s": {n: count / elapsed for n, count in counts.items()}}


def run(name, path, args, expected):
    with socket.socket() as server, ThreadPoolExecutor(max_workers=1) as worker, \
            core(name, path) as (addr, read):
        warmup(addr, server, worker)

        # No polling or requests during idle. Record CPU time, not CPU%.
        time.sleep(.3)
        before = read()
        start = CLOCK()
        time.sleep(args.idle)
        ready = read()
        seconds = CLOCK() - start
        result = {
            "warm_footprint_mib": ready.footprint / MIB,
            "warm_rss_mib": ready.rss / MIB,
            "idle_cpu_ms_per_s": (ready.cpu_ms - before.cpu_ms) / seconds,
            "idle_package_wakeups_per_s": (ready.pkg_wakeups - before.pkg_wakeups) / seconds,
            "idle_interrupt_wakeups_per_s": (ready.intr_wakeups - before.intr_wakeups) / seconds,
        }
        times = {p: [] for p in PROTO}
        for _ in range(args.samples):
            for proto in PROTO:
                start = CLOCK()
                with tunnel(addr, server, proto):
                    times[proto].append((CLOCK() - start) * 1000)
        for proto, data in times.items():
            result[f"{proto}_p50_ms"] = statistics.median(data)
            result[f"{proto}_p95_ms"] = sorted(data)[math.ceil(.95 * len(data)) - 1]
            with tunnel(addr, server, proto) as pair:
                before = read()
                result[f"{proto}_download_mib_s"] = download(*pair, args.mib, worker, expected)
                after = read()
                result[f"{proto}_download_cpu_ms"] = after.cpu_ms - before.cpu_ms
                energy = energy_mj(before, after)
                if energy is not None:
                    result[f"{proto}_download_energy_mj"] = energy

        time.sleep(.2)
        empty = read()
        with ExitStack() as live:
            pairs = [live.enter_context(tunnel(addr, server, PROTO[i % 2]))
                     for i in range(args.connections)]
            time.sleep(.3)
            held = read()
            result.update({
                "held_footprint_mib": held.footprint / MIB,
                "held_rss_mib": held.rss / MIB,
                "held_growth_mib": (held.footprint - empty.footprint) / MIB,
            })
            for pair in pairs:
                ping(*pair)
        return {key: round(value, 4) for key, value in result.items()}


def compare_args(cli, allow_single=True):
    cli.add_argument("--seoto", type=Path, default=Path("target/release/seoto"))
    reference = cli.add_mutually_exclusive_group()
    reference.add_argument("--mihomo", type=Path, default=Path(MIHOMO))
    reference.add_argument("--meow", type=Path, help="use a meow-rs executable or its Verge wrapper as reference")
    if allow_single:
        cli.add_argument("--only", choices=("seoto", "mihomo", "meow"))


def compare_paths(args):
    single = getattr(args, "only", None)
    reference = "meow" if args.meow is not None else "mihomo"
    if single and single not in ("seoto", reference):
        raise SystemExit("choose a matching reference executable with --meow or --mihomo")
    names = [single] if single else [reference, "seoto"]
    return {name: getattr(args, name).resolve(strict=True) for name in names}


def round_order(names, index):
    """Alternate a pair, or rotate all six orders of three cores."""
    order = list(names)
    if index % 2:
        order.reverse()
    if len(order) == 3:
        offset = (index // 2) % 3
        order = order[offset:] + order[:offset]
    return order


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--debug-log", action="store_true")
    cli.add_argument("--previous", type=Path,
                     help="optional previous Seoto build for a paired regression check")
    compare_args(cli)
    cli.add_argument("--all-cores", type=Path, nargs=2, metavar=("CLASH_RS", "MEOW"),
                     help="add a second benchmark pair, with paths to clash-rs and meow-rs")
    cli.add_argument("--wake-window", type=float, default=0, metavar="SECONDS",
                     help="separate simultaneous idle sample (default: disabled)")
    cli.add_argument("--idle", type=float, default=3, help="seconds of undisturbed idle per run")
    cli.add_argument("--rounds", type=int, default=3)
    cli.add_argument("--samples", type=int, default=120, help="new tunnels per protocol per run")
    cli.add_argument("--mib", type=int, default=128, help="download size per protocol per run")
    cli.add_argument("--connections", type=int, default=100, help="simultaneous idle tunnels")
    args = cli.parse_args()
    if args.debug_log:
        global LOG_LEVEL
        LOG_LEVEL = "debug"
    if sys.platform != "darwin":
        cli.error("requires macOS proc_pid_rusage")
    if not .1 <= args.idle <= 3600 or min(args.rounds, args.samples, args.mib, args.connections) < 1:
        cli.error("expected positive counts and 0.1 to 3600 seconds of idle time")
    if args.all_cores and (args.only or args.meow):
        cli.error("--all-cores cannot be combined with --only or --meow")
    if args.wake_window and not .1 <= args.wake_window <= 3600:
        cli.error("--wake-window must be 0 or between 0.1 and 3600 seconds")
    binaries = compare_paths(args)
    if args.previous is not None:
        if args.only:
            cli.error("--previous requires a paired benchmark")
        binaries["previous"] = args.previous.resolve(strict=True)
    pairs = [list(binaries)]
    if args.all_cores:
        clash, meow = args.all_cores
        binaries.update({"meow": meow.resolve(strict=True), "clash-rs": clash.resolve(strict=True)})
        pairs.append(["meow", "clash-rs"])
    runs = {name: [] for name in binaries}
    expected = checksum(args.mib)
    for names in pairs:
        for i in range(args.rounds):
            for name in round_order(names, i):
                print(f"round {i + 1}/{args.rounds}  {name}", file=sys.stderr, flush=True)
                runs[name].append(run(name, binaries[name], args, expected))
    summary = {name: {k: statistics.median(row[k] for row in rows) for k in rows[0] if all(k in r for r in rows)}
               for name, rows in runs.items()}
    extra = {}
    if args.all_cores:
        extra["executable_mib"] = {n: p.stat().st_size / MIB for n, p in binaries.items()}
    if args.wake_window:
        print(f"idle window: {args.wake_window:g}s", file=sys.stderr, flush=True)
        extra["idle_window"] = idle_window(binaries, args.wake_window)
    print(json.dumps({
        "workload": {"rules": len(list(rules())), "idle_seconds": args.idle,
                     "connect_samples_per_protocol": args.samples,
                     "download_mib_per_protocol": args.mib, "held_connections": args.connections},
        "median": summary, "runs": runs, **extra,
    }, indent=2))


if __name__ == "__main__":
    main()
