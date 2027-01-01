#!/usr/bin/env python3
"""Measure repeated reloads of the active Verge profile on macOS.

One isolated Seoto process, a private Unix controller and loopback DNS.
The child may read the original profile but cannot write into its directory
or dial external IPs. Profiles requiring an uncached download may not start.
Only aggregate measurements are printed. Reload times include the local
control request and exclude DNS verification and the settling interval.
"""
import argparse
from contextlib import ExitStack, contextmanager
import http.client
import json
import math
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
import bench
import probe
import smoke


# --no-probes disables health checks, but a real profile can also contain
# auto-updating providers. Enforce isolation independently of its contents.
SANDBOX = """
(version 1)
(allow default)
(deny file-write* (subpath (param "VERGE")))
(deny network-outbound (remote ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))
"""


class UnixController(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=20)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def configs(path, reload=False, force=False):
    conn = UnixController(path)
    try:
        if reload:
            # An empty update re-reads the original --verge file each time.
            conn.request("PUT", "/configs?force=true" if force else "/configs", b"{}", {"Content-Type": "application/json"})
        else:
            conn.request("GET", "/configs")
        reply = conn.getresponse()
        if reply.status != (204 if reload else 200):
            raise RuntimeError(f"controller returned HTTP {reply.status}")
        body = reply.read()
        if not reload:
            return json.loads(body)
    finally:
        conn.close()


@contextmanager
def isolated(binary):
    with tempfile.TemporaryDirectory(prefix="seoto-reload-", dir="/tmp") as root:
        path = Path(root) / "api.sock"
        with ExitStack() as reservations:
            mixed = smoke.port_pair(reservations)
            dns = smoke.port_pair(reservations)
        command = [
            "/usr/bin/sandbox-exec", "-D", f"VERGE={probe.PROFILE.parent.resolve()}",
            "-p", SANDBOX, str(binary.resolve(strict=True)), "--verge", "--isolated",
            str(mixed), "--no-probes", "--dns-port", str(dns), "-ext-ctl-unix", str(path),
        ]
        child = subprocess.Popen(
            command, cwd=root, env={"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 25
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    settings = configs(path)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(.025)
            else:
                raise RuntimeError("isolated core failed to start under the macOS sandbox")
            if (settings["mixed-port"] != mixed or settings["allow-lan"]
                    or settings["tun"]["enable"] or settings["profile"]["store-fake-ip"]
                    or settings["dns"]["listen"] != f"127.0.0.1:{dns}"
                    or settings["dns"]["enhanced-mode"] != "fake-ip"):
                raise RuntimeError("expected isolated listeners and in-memory fake-IP DNS")
            yield path, dns, bench.sampler(child.pid)
            if child.poll() is not None:
                raise RuntimeError("core exited during measurement")
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if path.exists():
            raise RuntimeError("controller socket survived shutdown")


def measure(binary, rounds, count, force):
    with isolated(binary) as (path, dns, read):
        names = [f"reload-{i}.seoto.test" for i in range(count)]
        expected = {name: smoke.resolve(dns, name, False) for name in names}
        if len(set(expected.values())) != count:
            raise RuntimeError("seed names did not receive distinct fake IPs")
        time.sleep(.25)
        base = read()
        rows = []
        for iteration in range(1, rounds + 1):
            before = read()
            start = time.perf_counter()
            configs(path, reload=True,force=force)
            wall_ms = (time.perf_counter() - start) * 1000
            after = read()
            # First allocate a new name, then revisit the old names in reverse.
            # A freshly reset deterministic pool must not pass by replaying
            # its original allocation order. Check earlier additions as well.
            fresh = f"after-{iteration}.seoto.test"
            ip = smoke.resolve(dns, fresh, False)
            if ip in expected.values():
                raise RuntimeError(f"reload {iteration} reused an existing fake IP")
            for i, name in enumerate(reversed(expected)):
                if smoke.resolve(dns, name, bool((i + iteration) % 2)) != expected[name]:
                    raise RuntimeError(f"reload {iteration} lost a previous fake IP")
            expected[fresh] = ip
            time.sleep(.05)
            settled = read()
            rows.append({
                "iteration": iteration,
                "reload_ms": round(wall_ms, 3),
                "reload_cpu_ms": round(after.cpu_ms - before.cpu_ms, 3),
                "retained": len(expected) - 1,
                "footprint_mib": round(settled.footprint / bench.MIB, 3),
                "rss_mib": round(settled.rss / bench.MIB, 3),
            })
        times = sorted(row["reload_ms"] for row in rows)
        return {
            "reloads": rounds, "forced":force,
            "seed_names": count,
            "final_distinct_mappings": len(expected),
            "total_rechecks": sum(row["retained"] for row in rows),
            "median_reload_ms": round(statistics.median(times), 3),
            "p95_reload_ms": times[math.ceil(.95 * rounds) - 1],
            "total_reload_cpu_ms": round(sum(row["reload_cpu_ms"] for row in rows), 3),
            "total_cpu_ms_including_checks": round(settled.cpu_ms - base.cpu_ms, 3),
            "initial_footprint_mib": round(base.footprint / bench.MIB, 3),
            "final_footprint_mib": rows[-1]["footprint_mib"],
            "footprint_growth_mib": round((settled.footprint - base.footprint) / bench.MIB, 3),
            "max_settled_footprint_mib": max(row["footprint_mib"] for row in rows),
            "samples": rows,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seoto", type=Path, default=probe.BINARY)
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--names", type=int, default=32)
    parser.add_argument("--force", action="store_true", help="force rebuilding the routing graph even with unchanged input")
    args = parser.parse_args()
    if args.rounds < 1 or args.names < 2 or args.rounds + args.names > 65531:
        parser.error("require at least 1 reload and 2 names fitting in the fake-IP pool")
    print(json.dumps(measure(args.seoto, args.rounds, args.names, args.force), indent=2))
