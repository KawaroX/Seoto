#!/usr/bin/env python3
"""Run a disposable controller, DNS and traffic regression with no system changes.

Usage from the repository root: python3 tests/integration/controller_check.py [--seoto PATH].
Only synthetic files, private Unix sockets and loopback destinations are used.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from urllib.parse import urlencode

sys.dont_write_bytecode = True
import smoke
from smoke import LOCAL, WAIT, bound, connect, exact, require


def eventually(check, message):
    deadline = time.monotonic() + WAIT
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.025)
    raise AssertionError(message)


class Controller:
    def __init__(self, root, udp):
        self.root = root
        self.unix = root / "control.sock"
        self.config = root / "config.yaml"
        self.secret = secrets.token_hex(24)
        self.upstream = udp.getsockname()[1]
        with ExitStack() as reserved:
            self.port, self.mixed, self.moved, self.dns = (
                smoke.port_pair(reserved) for _ in range(4)
            )

    def profile(self, mixed, marker):
        return f"""mixed-port: {mixed}
mode: rule
log-level: info
allow-lan: false
bind-address: {LOCAL}
external-controller: {LOCAL}:{self.port}
external-controller-unix: "{self.unix}"
secret: "{self.secret}"
tun:
  enable: false
profile:
  store-selected: true
  store-fake-ip: true
dns:
  enable: true
  listen: {LOCAL}:{self.dns}
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-system-hosts: false
  nameserver: ["{LOCAL}:{self.upstream}"]
  direct-nameserver: ["{LOCAL}:{self.upstream}"]
  proxy-server-nameserver: ["{LOCAL}:{self.upstream}"]
proxy-providers:
  local:
    type: file
    path: nodes.yaml
rule-providers:
  blocked:
    type: file
    behavior: domain
    format: text
    path: blocked.txt
proxy-groups:
  - name: pick
    type: select
    proxies: [DIRECT, REJECT]
  - name: subscription
    type: select
    use: [local]
rules:
  - RULE-SET,blocked,REJECT
  - DOMAIN,{marker}.seoto.test,REJECT
  - MATCH,pick
"""

    def socket(self, unix):
        if not unix:
            return connect(self.port)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(WAIT)
        try:
            sock.connect(str(self.unix))
            return sock
        except BaseException:
            sock.close()
            raise

    def api(self, path, method="GET", data=None, status=200, unix=False, auth=True):
        conn = http.client.HTTPConnection(LOCAL, self.port, timeout=WAIT)
        try:
            conn.sock = self.socket(unix)
            headers = {}
            if auth and not unix:
                headers["Authorization"] = "Bearer " + self.secret
            if data is not None:
                headers["Content-Type"] = "application/json"
                data = json.dumps(data)
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            expected = (status,) if isinstance(status, int) else status
            require(response.status in expected, f"{method} {path} returned {response.status}")
            require(self.secret.encode() not in raw, "controller leaked the configured secret")
            return json.loads(raw) if raw and response.status == 200 else None
        finally:
            conn.close()

    @contextmanager
    def websocket(self, path, unix=False):
        key = base64.b64encode(secrets.token_bytes(16))
        auth = "" if unix else f"Authorization: Bearer {self.secret}\r\n"
        with self.socket(unix) as sock:
            sock.sendall((
                f"GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}"
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: {key.decode()}\r\n\r\n"
            ).encode())
            header = bytearray()
            while not header.endswith(b"\r\n\r\n"):
                require(len(header) < 8192, "oversized WebSocket response")
                header.extend(exact(sock, 1))
            accept = base64.b64encode(hashlib.sha1(
                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            ).digest())
            require(header.split()[1] == b"101" and accept in header, f"upgrade failed for {path}")

            def receive():
                op, length = exact(sock, 2)
                require(op == 0x81 and length < 128, "expected unmasked server JSON frame")
                if length in (126, 127):
                    length = int.from_bytes(exact(sock, 2 if length == 126 else 8), "big")
                require(0 < length < 2**20, "unexpected frame length")
                return json.loads(exact(sock, length))

            yield receive

    @contextmanager
    def launch(self, binary, *, probes=False):
        command = [str(binary), "-d", str(self.root), "-f", str(self.config),
                   "--mihomo-compat"]
        if not probes:
            command.append("--no-probes")
        with tempfile.TemporaryFile() as output:
            child = subprocess.Popen(command, cwd=self.root, env={
                "HOME": str(self.root), "PATH": "/usr/bin:/bin", "TMPDIR": str(self.root)
            }, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
            try:
                def started():
                    require(child.poll() is None, "Seoto exited during startup")
                    try:
                        with self.socket(True), self.socket(False), connect(self.mixed):
                            return True
                    except (ConnectionRefusedError, FileNotFoundError):
                        return False
                eventually(started, "listeners did not become ready")
                st = self.unix.stat()
                require(stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
                        and st.st_uid == os.geteuid(), "unexpected controller socket permissions")
                yield
                require(child.poll() is None, "Seoto exited unexpectedly")
            except Exception:
                output.seek(0)
                excerpt = output.read().decode(errors="replace").replace(self.secret, "<redacted>")
                print(excerpt[-1200:], file=sys.stderr)
                raise
            finally:
                child.terminate()
                try:
                    child.wait(timeout=WAIT)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            require(child.returncode == 0 and not self.unix.exists(), "unclean controller shutdown")


@contextmanager
def tunnel(proxy, origin):
    with connect(proxy) as client:
        smoke.socks(client, 1, smoke.endpoint(*origin.getsockname()))
        with origin.accept()[0] as server:
            server.settimeout(WAIT)
            pair = client, server
            exchange(pair)
            yield pair


def exchange(pair):
    client, server = pair
    payload = secrets.token_bytes(128)
    client.sendall(payload)
    require(exact(server, len(payload)) == payload, "tunnel lost upload bytes")
    server.sendall(payload[::-1])
    require(exact(client, len(payload)) == payload[::-1], "tunnel lost download bytes")


def closed(pair):
    for sock in pair:
        try:
            require(not sock.recv(1), "closed transfer returned data")
        except ConnectionResetError:
            pass


def refusing(port):
    try:
        with connect(port):
            return False
    except ConnectionRefusedError:
        return True


def check_delay(c):
    with ExitStack() as scope:
        probe = bound(scope)
        port = probe.getsockname()[1]
        requests = []

        def reply():
            for _ in range(2):
                with probe.accept()[0] as client:
                    client.settimeout(WAIT)
                    data = bytearray()
                    while not data.endswith(b"\r\n\r\n"):
                        require(len(data) < 8192, "oversize delay request")
                        data.extend(exact(client, 1))
                    requests.append(data.split()[1])
                    client.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

        thread = threading.Thread(target=reply, daemon=True)
        thread.start()
        params = urlencode({"url": f"http://{LOCAL}:{port}/probe", "timeout": 2000, "expected": 204})
        require("delay" in c.api("/proxies/DIRECT/delay?" + params), "missing probe result")
        delays = c.api("/group/pick/delay?" + params)
        require("DIRECT" in delays and delays.get("REJECT") == 0, "bad group delays")
        thread.join(WAIT)
        require(requests == [b"/probe"] * 2, "probe did not use the requested local target")
        require(bool(c.api("/proxies/DIRECT")["history"]), "probe history missing")
        print("PASS single and group delays against a local HTTP 204 origin")


def check_api(c, seen):
    c.api("/configs", status=401, auth=False)
    c.api("/connections", status=401, auth=False)
    require(c.api("/version", unix=True)["meta"], "missing API metadata")
    require(c.api("/configs")["mixed-port"] == c.mixed, "wrong initial listener")
    require(c.api("/memory")["inuse"] > 0, "missing memory reading")
    require(len(c.api("/rules")["rules"]) == 3, "wrong rule count")
    require(c.api("/group/pick")["now"] == "DIRECT", "initial selector mismatch")
    require(c.api("/proxies")["proxies"]["pick"]["all"] == ["DIRECT", "REJECT"],
            "selector members missing")
    c.api("/proxies/pick", "PUT", {"name": "invalid"}, 400)
    c.api("/proxies/pick", "PUT", {"name": "REJECT"}, 204, unix=True)
    require(c.api("/proxies/pick")["now"] == "REJECT", "group select did not apply")
    c.api("/proxies/pick", "PUT", {"name": "DIRECT"}, 204)
    for mode in ("global", "direct", "rule"):
        c.api("/configs", "PATCH", {"mode": mode}, 204)
        require(c.api("/configs")["mode"].lower() == mode, "mode change did not apply")
    c.api("/configs", "PATCH", {"mode": "invalid"}, 400)
    tuning = {"keep-alive-idle": 90, "keep-alive-interval": 31, "disable-keep-alive": False}
    c.api("/configs", "PATCH", tuning, 204)
    current = c.api("/configs")
    require(all(current.get(k) == v for k,v in tuning.items()), "missing keepalive setting")
    c.api("/configs", "PATCH", {"keep-alive-interval": 65536}, 400)
    require(c.api("/configs")["keep-alive-interval"] == 31, "invalid keepalive committed")
    c.api("/configs", "PATCH", {"global-ua": "invalid\r\nX: header"}, 400)
    require(c.api("/configs")["global-ua"] == current["global-ua"], "invalid UA committed")
    c.api("/configs", "PATCH", {"log-level": "debug"}, 204)
    require(c.api("/configs")["log-level"] == "debug", "verbosity patch ignored")
    c.api("/configs", "PATCH", {"log-level": "info"}, 204)
    c.api("/configs", "PATCH", {"tun": {"inet4-route-address": ["192.0.2.0/24"],
          "inet4-route-exclude-address": ["192.0.2.7/32"]}}, 204)
    tun = c.api("/configs")["tun"]
    require(tun["route-address"] == ["192.0.2.0/24"] and
            tun["route-exclude-address"] == ["192.0.2.7/32"], "legacy TUN patch failed")
    c.api("/configs", "PATCH", {"tun": {"inet4-route-address": [], "route-address": []}}, 400)
    require(c.api("/configs")["tun"] == tun, "duplicate TUN fields changed state")
    c.api("/configs", "PATCH", {"tun": {"route-address": [], "route-exclude-address": []}}, 204)
    cleared = c.api("/configs")["tun"]
    require(not any(key in cleared for key in ("route-address", "route-exclude-address",
                                               "inet4-route-address", "inet4-route-exclude-address")),
            "cleared route fields or legacy TUN aliases still present")
    print("PASS loopback Bearer and private Unix control, mode, rules and selection")
    require(c.api("/providers/proxies")["providers"]["local"]["proxies"][0]["name"] == "fixture",
            "proxy provider contents missing")
    require(c.api("/providers/proxies/local/fixture")["provider-name"] == "local",
            "missing provider attribution")
    c.api("/providers/proxies/other/fixture", status=404)
    c.api("/providers/proxies/local", "PUT", status=204)
    require(c.api("/providers/rules")["providers"]["blocked"]["ruleCount"] == 1,
            "rule provider contents missing")
    (c.root / "blocked.txt").write_text("bad.seoto.test\nother.seoto.test\n")
    c.api("/providers/rules/blocked", "PUT", status=204)
    require(c.api("/providers/rules/blocked")["ruleCount"] == 2, "provider refresh failed")
    query = "/dns/query?name=probe.seoto.test&type=A"
    require(c.api(query)["Answer"][0]["data"] == LOCAL, "wrong resolver diagnostics")
    count = len(seen)
    c.api(query)
    require(len(seen) == count, "second DNS query bypassed cache")
    c.api("/cache/dns/flush", "POST", status=204)
    c.api(query)
    require(len(seen) > count, "DNS cache was not flushed")
    c.api("/cache/fakeip/flush", "POST", status=204)
    print("PASS provider listings, file refresh, real DNS answers and cache flush")


def check_reload(c, origin):
    fake = smoke.resolve(c.dns, "preserved.seoto.test", False)
    with ExitStack() as scope:
        logs = scope.enter_context(c.websocket("/logs?level=info", unix=True))
        traffic = scope.enter_context(c.websocket("/traffic?interval=150"))
        flows = scope.enter_context(c.websocket("/connections?interval=150", unix=True))
        memory = scope.enter_context(c.websocket("/memory"))
        require(memory()["inuse"] > 0, "missing memory stream")
        existing = scope.enter_context(tunnel(c.mixed, origin))
        require(logs().get("type") == "info", "missing connection log")
        eventually(lambda: traffic()["up"] > 0, "no live upload traffic")
        eventually(lambda: bool(flows()["connections"]), "no live WebSocket transfer")
        snapshot = c.api("/connections")
        require(snapshot["uploadTotal"] >= 128 and snapshot["downloadTotal"] >= 128,
                "connection totals did not include live traffic")
        sample=c.api("/traffic")
        require((sample["upTotal"],sample["downTotal"])==(snapshot["uploadTotal"],snapshot["downloadTotal"]), "dashboard totals mismatch")
        tick=traffic()
        require("upTotal" in tick and "downTotal" in tick,"missing cumulative traffic on WS")
        require(len(snapshot["connections"]) == 1, "unexpected active flow count")
        row = snapshot["connections"][0]
        conn = "/connections/" + row["id"]
        require(c.api(conn)["metadata"]["destinationPort"] == str(origin.getsockname()[1]),
                "missing destination metadata")
        print("PASS Unix and TCP WebSockets, logs, traffic, memory and live transfers")

        c.api("/configs", "PATCH", {"inbound-tfo": True}, 204)
        require(c.api("/configs").get("inbound-tfo") is True, "TCP Fast Open not published")
        c.api("/configs", "PATCH", {"inbound-tfo": "false"}, 400)
        exchange(existing)
        smoke.check_tcp(c.mixed, origin, LOCAL, http=True)
        with ExitStack() as blocker:
            busy = bound(blocker).getsockname()[1]
            c.api("/configs", "PATCH", {"mixed-port": busy, "mode": "direct", "inbound-tfo":False}, 400)
            cfg = c.api("/configs")
            require(cfg["mixed-port"] == c.mixed and cfg["mode"].lower() == "rule" and cfg["inbound-tfo"] is True,
                    "occupied port partially committed configuration")
            exchange(existing)
        c.api("/configs", "PATCH", {"mixed-port": c.moved}, 204)
        eventually(lambda: refusing(c.mixed), "old proxy port remained open")
        smoke.check_tcp(c.moved, origin, LOCAL, http=False)
        require(c.api("/configs")["inbound-tfo"] is True, "TFO lost on port migration")
        c.api("/configs", "PATCH", {"inbound-tfo": False}, 204)
        require(c.api("/configs")["inbound-tfo"] is False, "TFO did not disable")
        exchange(existing)
        print("PASS TCP Fast Open, port migration and atomic rollback while a tunnel remains open")

        new_file = c.root / "updated.yaml"
        new_file.write_text(c.profile(c.moved, "disk"))
        updates = [({"path": str(new_file)}, "disk"),
                   ({"payload": c.profile(c.moved, "inline")}, "inline")]
        for data, marker in updates:
            c.api("/configs?force=true", "PUT", data, 204, unix=True)
            require(any(r["payload"] == marker + ".seoto.test" for r in c.api("/rules")["rules"]),
                    "rules did not change after reload")
            exchange(existing)
            # Use the *old* mapping before a new DNS lookup could recreate it.
            smoke.check_tcp(c.moved, origin, fake, http=False)
            require(smoke.resolve(c.dns, "preserved.seoto.test", True) == fake,
                    "fake-IP identity changed on reload")
            require(c.api(conn)["id"] == row["id"], "reload dropped connection state")
        c.api("/configs", "PUT", {"payload": "rules: [broken"}, 400)
        exchange(existing)
        print("PASS path and payload reload, rejected malformed YAML, stable fake IP and old flows")

        c.api(conn, "DELETE", status=204)
        closed(existing)
        eventually(lambda: not c.api("/connections")["connections"], "single close did not finish")
        a = scope.enter_context(tunnel(c.moved, origin))
        b = scope.enter_context(tunnel(c.moved, origin))
        c.api("/connections", "DELETE", status=204)
        closed(a)
        closed(b)
        eventually(lambda: not c.api("/connections")["connections"], "bulk close did not finish")
        print("PASS targeted close and close-all")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seoto", type=Path, default=Path("target/release/seoto"))
    binary = parser.parse_args().seoto.resolve(strict=True)
    with ExitStack() as scope:
        root = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix="seoto-ctl-", dir="/tmp"))).resolve()
        origin = bound(scope)
        upstream = bound(scope, socket.SOCK_DGRAM)
        stop, seen = threading.Event(), []
        thread = threading.Thread(target=smoke.mock_dns, args=(upstream, stop, seen), daemon=True)
        thread.start()
        scope.callback(thread.join, 1)
        scope.callback(stop.set)
        c = Controller(root, upstream)
        c.config.write_text(c.profile(c.mixed, "initial"))
        (root / "nodes.yaml").write_text(
            f"proxies:\n  - {{name: fixture, type: socks5, server: {LOCAL}, port: {origin.getsockname()[1]}}}\n"
        )
        (root / "blocked.txt").write_text("bad.seoto.test\n")
        with c.launch(binary):
            check_api(c, seen)
            check_delay(c)
            check_reload(c, origin)
            c.api("/proxies/pick", "PUT", {"name": "REJECT"}, 204)
            names = [f"persist-{i}.seoto.test" for i in range(6)]
            saved = {name: smoke.resolve(c.dns, name, tcp=False) for name in names}
            require(len(set(saved.values())) == len(names), "duplicate fake-IP allocation")
        for filename in (".seoto-fakeip-198.18.0.0-16.json", ".seoto-selected.json"):
            info = (root / filename).lstat()
            require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_uid == os.geteuid(), "unsafe persistence file permissions")
        with c.launch(binary):
            for name in reversed(names):
                require(smoke.resolve(c.dns, name, tcp=True) == saved[name],
                        "fake-IP allocation not restored across restart")
            print("PASS owner-only persistence files and reverse-order fake-IP restoration")
            require(c.api("/proxies/pick")["now"] == "REJECT", "store-selected not restored")
            smoke.check_refusal(c.mixed, origin, LOCAL)
        print("PASS clean restart, persisted selection and real REJECT routing")


if __name__ == "__main__":
    main()
