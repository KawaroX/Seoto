#!/usr/bin/env python3
"""Offline Geo refresh checks. Synthetic DAT files, private Unix API and loopback HTTP only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import stat
import sys
import threading
import time

sys.dont_write_bytecode = True
from controller_check import eventually
from geodata_check import dat, dns
from geosite_check import sites
from mihomo_check import attempt, call, run, wait_for_forwarding
from smoke import LOCAL, WAIT, bound, require, resolve


DEFAULT_BASE = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/"
DEFAULTS = {"geo-ip": DEFAULT_BASE + "geoip.dat", "geo-site": DEFAULT_BASE + "geosite.dat",
            "mmdb": DEFAULT_BASE + "geoip.metadb", "asn": DEFAULT_BASE + "GeoLite2-ASN.mmdb"}
OLD = {"geoip": dat([(LOCAL, 32)]), "geosite": sites(False)}
NEW = {"geoip": dat([("192.0.2.0", 24)]), "geosite": sites(True)}


class Source(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        name = self.path.lstrip("/")
        self.server.requests.append(name)
        if name == self.server.hold:
            self.server.started.set()
            if not self.server.resume.wait(2 * WAIT):
                self.send_error(504)
                return
        response = self.server.data.get(name)
        if response is None:
            self.send_error(404)
            return
        if isinstance(response, str):
            self.send_response(302)
            self.send_header("Location", response)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


@contextmanager
def source():
    with ThreadingHTTPServer((LOCAL, 0), Source) as server:
        server.requests = []
        server.data = dict(NEW)
        server.hold = None
        server.started = threading.Event()
        server.resume = threading.Event()
        server.base = f"http://{LOCAL}:{server.server_port}/"
        worker = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.resume.set()
            server.shutdown()
            worker.join(WAIT)


def baseline(binary, seoto):
    def configure(c, _):
        # No active Geo reader. Default remote URLs must never be fetched.
        c.config.write_text(json.dumps({
            "mixed-port": c.mixed, "tun": {"enable": False}, "dns": {"enable": False},
            "allow-lan": False, "rules": ["MATCH,REJECT"],
        }))

    with run(binary, seoto, configure) as c:
        def configured():
            cfg = call(c, "/configs")[1]
            return (cfg.get("geo-auto-update") is False and cfg.get("geo-update-interval") == 24
                    and cfg.get("geox-url") == DEFAULTS)
        eventually(configured, "unexpected Geo defaults")
        require(call(c, "/configs", "PATCH", {"geo-update-interval": 6})[0] == 204,
                "Geo config PATCH status mismatch")
        require(configured(), "PATCH unexpectedly altered Geo update settings")


@contextmanager
def fixture(binary, seoto, active, auto=False, old=True, reject=False, corrupt=False):
    with ExitStack() as scope:
        server = scope.enter_context(source())
        if corrupt:
            server.data["geoip"] = b"\x0a\xff"
        ready = bound(scope)
        origin = bound(scope)
        origin.settimeout(.35)
        backup = bound(scope, socket.SOCK_DGRAM)
        stop = threading.Event()

        def configure(c, primary):
            for name, data in OLD.items():
                file = c.root / (name + ".dat")
                file.write_bytes(data)
                file.chmod(0o640)
                if old:
                    os.utime(file, (1000, 1000))
            for sock, alternate in [(primary, False), (backup, True)]:
                # The controller closes primary before these callbacks run.
                reader = scope.enter_context(sock.dup())
                worker = threading.Thread(target=dns, args=(reader, stop, alternate), daemon=True)
                worker.start()
                scope.callback(worker.join, 1)
            scope.callback(stop.set)
            dns_config = {
                "enable": True, "listen": f"{LOCAL}:{c.dns}", "ipv6": False,
                "enhanced-mode": "redir-host", "use-system-hosts": False,
                "nameserver": [f"{LOCAL}:{c.upstream}"],
            }
            rules = [f"DST-PORT,{ready.getsockname()[1]},DIRECT",
                     f"DST-PORT,{server.server_port}," + ("REJECT" if reject else "DIRECT")]
            if "geosite" in active:
                dns_config["nameserver-policy"] = {
                    "geosite:group@RED@blue": f"{LOCAL}:{backup.getsockname()[1]}"}
                rules.append("GEOSITE,group@RED@blue,REJECT")
            if "geoip" in active:
                rules.append("GEOIP,ZZ,DIRECT,no-resolve")
            urls = {key: server.base + key for key in ("geoip", "geosite", "mmdb", "asn")}
            c.config.write_text(json.dumps({
                "mode": "rule", "allow-lan": False, "mixed-port": c.mixed, "ipv6": False,
                "tun": {"enable": False}, "dns": dns_config, "geodata-mode": True,
                "geo-auto-update": auto, "geo-update-interval": 1, "geox-url": urls,
                "rules": rules + ["MATCH,REJECT"],
            }))

        c = scope.enter_context(run(binary, seoto, configure))
        wait_for_forwarding(c, ready)
        cfg = call(c, "/configs")[1]
        require(cfg["geo-auto-update"] is auto and cfg["geo-update-interval"] == 1,
                "Geo interval or auto flag changed")
        for item, path in [("geo-ip", "geoip"), ("geo-site", "geosite"),
                           ("mmdb", "mmdb"), ("asn", "asn")]:
            require(cfg["geox-url"][item] == server.base + path, "unexpected Geo URL mapping")
        yield c, server, origin


def current(c):
    result = {}
    for kind in OLD:
        path = c.root / (kind + ".dat")
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode), "database is no longer a regular file")
        result[kind] = (path.read_bytes(), info.st_ino, info.st_uid, info.st_gid,
                        stat.S_IMODE(info.st_mode))
    return result


def delivery(c, origin, updated):
    require(attempt(c, origin) is not updated, "wrong active country rule after Geo refresh")
    addresses = [resolve(c.dns, name + ".test", False, expect_fake=False)
                 for name in ("in", "out")]
    expected = ["203.0.113.8", "198.51.100.9"] if updated else ["192.0.2.9", "203.0.113.8"]
    require(addresses == expected, "stale or inconsistent GeoSite DNS policy")


def check_manual(binary, seoto):
    for active in [(), ("geoip",), ("geosite",), ("geoip", "geosite")]:
        with fixture(binary, seoto, active) as (c, server, origin):
            require(not server.requests, "unrequested automatic Geo download")
            before = current(c)
            if seoto and len(active) == 2:
                delivery(c, origin, False)
            for path in ("/upgrade/geo", "/configs/geo"):
                server.requests.clear()
                status = call(c, path, "POST")[0]
                require(status == 204, f"{path} returned {status}")
                require(sorted(server.requests) == sorted(active), "unexpected manual download set")
            if seoto:
                after = current(c)
                for name, record in after.items():
                    if name in active:
                        require(record[0] == NEW[name] and record[2:] == before[name][2:],
                                "wrong contents or owner/read permissions")
                    else:
                        require(record == before[name], "unused database touched")
                if len(active) == 2:
                    delivery(c, origin, True)
    print("PASS manual Geo update endpoints and active readers", "Seoto" if seoto else "mihomo")


def check_auto(binary, seoto):
    with fixture(binary, seoto, tuple(OLD), auto=True, old=False) as (_, server, _):
        time.sleep(.3)
        require(not server.requests, "fresh files downloaded prematurely")
    with fixture(binary, seoto, tuple(OLD), auto=True) as (c, server, origin):
        eventually(lambda: all((c.root / (key + ".dat")).read_bytes() == value
                               for key, value in NEW.items()), "automatic Geo upgrade did not finish")
        if seoto:
            delivery(c, origin, True)
        time.sleep(.25)
        require(sorted(server.requests) == sorted(NEW), "unexpected repeat after automatic update")
    print("PASS automatic Geo update and freshness", "Seoto" if seoto else "mihomo")


def check_rollback(binary):
    with fixture(binary, True, tuple(OLD)) as (c, server, origin):
        baseline = current(c)
        delivery(c, origin, False)
        # Invalid wire data, valid database missing an active category, and
        # a cross-origin redirect must all fail without a partial replacement.
        with source() as other:
            for bad in (b"\x0a\x10", NEW["geosite"].replace(b"GROUP", b"OTHER"),
                        other.base + "geosite"):
                server.data["geosite"] = bad
                require(call(c, "/upgrade/geo", "POST")[0] == 500, "bad update succeeded")
                require(current(c) == baseline, "failed refresh replaced a database")
                require(not list(c.root.glob(".seoto-geo-*.tmp")), "Geo staging file leaked")
                delivery(c, origin, False)
            require(not other.requests, "followed a cross-origin loopback redirect")
        file = c.root / "geoip.dat"
        held = c.root / "original.dat"
        file.rename(held)
        file.symlink_to(held)
        server.requests.clear()
        require(call(c, "/configs/geo", "POST")[0] == 500, "symlink was accepted")
        require(file.is_symlink() and held.read_bytes() == OLD["geoip"] and not server.requests,
                "symlink target modified or followed")
        file.unlink()
        held.rename(file)
        server.data.update({"geosite": "/next", "next": NEW["geosite"]})
        require(call(c, "/configs/geo", "POST")[0] == 204, "same-origin redirect failed")
        delivery(c, origin, True)
    with fixture(binary, True, ("geoip",), reject=True) as (c, server, _):
        require(call(c, "/upgrade/geo", "POST")[0] == 500 and not server.requests,
                "download bypassed REJECT")
    print("PASS atomic rollback, stale-cache isolation, symlinks, redirects and download routing")


def check_concurrent(binary):
    with fixture(binary, True, ("geoip",)) as (c, server, origin), \
            ThreadPoolExecutor(max_workers=2) as workers:
        original = current(c)
        server.hold = "geoip"
        first = workers.submit(call, c, "/upgrade/geo", "POST")

        def during(*args):
            result = workers.submit(call, c, *args).result(timeout=2)
            require(not first.done(), "Geo update was not in flight during the test")
            return result

        try:
            require(server.started.wait(WAIT), "download did not reach the HTTP barrier")
            require(during("/configs")[1]["geo-update-interval"] == 1,
                    "cannot query the live configuration during a download")
            require(during("/configs/geo", "POST")[0] == 500, "duplicate refresh was accepted")
            require(server.requests == ["geoip"], "concurrent requests started two downloads")
            require(attempt(c, origin), "active route stalled during a download")
            replacement = json.loads(c.config.read_text())
            server.data["replacement"] = NEW["geoip"]
            replacement["geox-url"]["geoip"] = server.base + "replacement"
            replacement["rules"].insert(0, "DOMAIN,new-generation.test,REJECT")
            require(during("/configs", "PUT", {"payload": json.dumps(replacement)})[0] == 204,
                    "reload blocked on the obsolete download")
            require(during("/rules")[1]["rules"][0]["payload"] == "new-generation.test",
                    "new route generation was not activated")
        finally:
            server.resume.set()
        require(first.result(timeout=WAIT)[0] == 500, "stale update was published")
        require(current(c) == original and not list(c.root.glob(".seoto-geo-*.tmp")),
                "stale update wrote files or leaked a staging inode")
        require(attempt(c, origin), "stale update displaced active rules")
        require(call(c, "/configs")[1]["geox-url"]["geo-ip"] == server.base + "replacement",
                "stale update undid the new source")
        require(call(c, "/upgrade/geo", "POST")[0] == 204 and
                server.requests == ["geoip", "replacement"] and not attempt(c, origin),
                "new source did not recover after the stale update")
    print("PASS concurrent request rejection and profile change during a suspended download")


def check_backoff(binary):
    with fixture(binary, True, ("geoip",), auto=True, corrupt=True) as (c, server, origin):
        eventually(lambda: server.requests and not list(c.root.glob(".seoto-geo-*.tmp")),
                   "failed automatic update did not finish")
        require(current(c)["geoip"][0] == OLD["geoip"] and attempt(c, origin),
                "automatic failure changed the active database")
        time.sleep(.5)
        require(server.requests == ["geoip"], "automatic failure retried without a cooldown")
        server.data.update(NEW)
        require(call(c, "/upgrade/geo", "POST")[0] == 204 and not attempt(c, origin),
                "manual retry blocked by automatic failure cooldown")
        require(server.requests == ["geoip", "geoip"], "unexpected extra retry")
    print("PASS automatic failure cooldown and immediate manual recovery")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", type=Path,
                        default=Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"))
    parser.add_argument("--seoto", type=Path, default=Path("target/compact/seoto"))
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    for binary, seoto in ((args.mihomo, False), (args.seoto, True)):
        baseline(binary, seoto)
        check_manual(binary, seoto)
        check_auto(binary, seoto)
        if args.reference_only:
            return
    check_rollback(args.seoto)
    check_concurrent(args.seoto)
    check_backoff(args.seoto)


if __name__ == "__main__":
    main()
