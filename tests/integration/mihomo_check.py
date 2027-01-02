#!/usr/bin/env python3
"""Compare local controller behavior against mihomo on a disposable profile.
All destinations are numeric loopback addresses. No TUN, real profiles, or
system settings are used. The reference binary is a read-only test fixture.
"""
import argparse
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from controller_check import Controller
from smoke import LOCAL, WAIT, endpoint, exact, require


class UnixController(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=20)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def call(c, path, method="GET", data=None):
    client = UnixController(c.unix)
    try:
        client.request(method, path, None if data is None else json.dumps(data),
                       {"Content-Type": "application/json"})
        response = client.getresponse()
        body = (response.readline(65536) if response.chunked and path in ("/traffic", "/memory")
                else response.read())
        return response.status, json.loads(body) if body and response.status == 200 else None
    finally:
        client.close()


@contextmanager
def run(binary, seoto, configure=None):
    with tempfile.TemporaryDirectory(prefix="seoto-control-", dir="/tmp") as root, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind((LOCAL, 0))
        c = Controller(Path(root), upstream)
        base = c.profile(c.mixed, "unused").split("proxy-providers:", 1)[0]
        base = base.replace(f'external-controller-unix: "{c.unix}"\n', '')
        base = base.replace(f'external-controller: {LOCAL}:{c.port}\n', '')
        c.config.write_text("inbound-tfo: true\n" + base + """proxy-groups:
  - name: pick
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,127.0.0.1/32,pick,no-resolve
  - MATCH,REJECT
""")
        if configure is not None:
            configure(c, upstream)
        args = [str(binary.resolve(strict=True)), "-d", root, "-f", str(c.config),
                "-ext-ctl-unix", str(c.unix)]
        if seoto:
            args += ["--mihomo-compat", "--no-probes"]
        child = subprocess.Popen(args, cwd=root, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env={"PATH": "/usr/bin:/bin", "HOME": root, "TMPDIR": root})
        try:
            deadline = time.monotonic()+WAIT
            while child.poll() is None and time.monotonic()<deadline:
                try:
                    status, _ = call(c, "/version")
                    require(status == 200, "private controller refused version")
                    break
                except (OSError, http.client.HTTPException):
                    time.sleep(.02)
            else:
                raise RuntimeError("private controller did not start")
            c.pid = child.pid
            yield c
            require(child.poll() is None, "unexpected core exit")
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=WAIT)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def attempt(c, origin):
    # Some cores reply to SOCKS CONNECT before routing. Only actual delivery
    # to a private origin counts as success.
    with socket.create_connection((LOCAL, c.mixed), timeout=WAIT) as client:
        client.sendall(b'\x05\x01\x00')
        require(exact(client, 2) == b'\x05\x00', "SOCKS greeting")
        client.sendall(b'\x05\x01\x00' + endpoint(*origin.getsockname()) + b'verify')
        try:
            with origin.accept()[0] as remote:
                remote.settimeout(WAIT)
                require(exact(remote, 6) == b'verify', "bad tunneled data")
                return True
        except socket.timeout:
            return False


def wait_for_forwarding(c, readiness_origin):
    """A separate test-only DST-PORT rule makes startup visible to the test.

    A bound mixed listener and a populated /rules may precede tunnel.OnRunning.
    Only the disposable readiness target can be retried. Each measured route
    is still attempted exactly once.
    """
    deadline = time.monotonic() + WAIT
    readiness_origin.settimeout(.15)
    while time.monotonic() < deadline:
        try:
            if attempt(c,readiness_origin):
                return
        except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
            time.sleep(.01)
    raise RuntimeError('private core did not reach forwarding state')


def inspect(binary, seoto, config_view=None):
    with run(binary, seoto) as c, socket.socket() as origin:
        origin.bind((LOCAL, 0))
        origin.listen(4)
        origin.settimeout(1)
        result = {"version": call(c, "/version")[1]["version"], "keys": {}, "cases": []}
        for path in ("/configs", "/connections", "/memory", "/traffic", "/group", "/proxies"):
            status, content = call(c, path)
            if status == 200:
                result["keys"][path] = sorted(content.keys())
        for patch in (None, {"0": True}, {"0": False, "bad": True},
                      {"1": True}, {"0": False, "1": None}):
            status = None if patch is None else call(c, "/rules/disable", "PATCH", patch)[0]
            passed = attempt(c, origin)
            rows = call(c, "/rules")[1]["rules"]
            require(len(rows) == 3, "unexpected rule inventory")
            result["cases"].append(dict(status=status, passed=passed,
                disabled=[r.get("extra",{}).get("disabled") for r in rows],
                hits=[r.get("extra",{}).get("hitCount") for r in rows]))
        result["extra_fields"] = sorted(rows[0].get("extra", {}))
        result["rules"] = [{k:row[k] for k in ("index","type","payload","proxy","size")} for row in rows]
        if config_view is not None:
            # The controller may answer before the listener and Geo updater
            # have been installed. Sample their state after actual forwarding.
            status, content = call(c, "/configs")
            require(status == 200 and content.get('mixed-port') == c.mixed, 'wrong mixed port')
            for field in ("inbound-tfo", "geodata-mode", "geodata-loader", "geosite-matcher"):
                result[field.replace("-", "_")] = content.get(field)
            config_view.update(content)
            config_view['mixed-port'] = '<bound>'
            result["keys"]["/configs"] = sorted(content)
        return result


def field_differences(reference, candidate, prefix=''):
    """Report field names only. Never serialize the private controller body."""
    for key, expected in sorted(reference.items()):
        path = prefix + key
        if key not in candidate:
            yield path, 'missing'
        elif type(candidate[key]) is not type(expected):
            yield path, 'type'
        elif isinstance(expected, dict):
            yield from field_differences(expected, candidate[key], path + '.')
        elif json.dumps(candidate[key], sort_keys=True) != json.dumps(expected, sort_keys=True):
            yield path, 'value'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seoto", type=Path, default=Path("target/compact/seoto"))
    parser.add_argument("--mihomo", type=Path, default=Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"))
    opts = parser.parse_args()
    expected, actual = {}, {}
    ref = inspect(opts.mihomo, False, expected)
    candidate = inspect(opts.seoto, True, actual)
    print(json.dumps(dict(reference=ref, seoto=candidate,
        config_differences=dict(field_differences(expected, actual)),
        missing_config_fields=sorted(set(ref["keys"]["/configs"]) - set(candidate["keys"]["/configs"]))),indent=2))
    for k in ("rules","extra_fields","cases","inbound_tfo","geodata_mode","geodata_loader","geosite_matcher"):
        require(ref[k] == candidate[k], f"controller difference: {k}")
    require(not dict(field_differences(expected, actual)), "configuration readback differs")
    require(candidate["inbound_tfo"] is True, "configured inbound TCP Fast Open is missing")
    require([case["passed"] for case in candidate["cases"]] == [False,True,True,False,False],
            "wrong route after disabling rules")


if __name__ == "__main__":
    main()
