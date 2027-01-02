"""Native CI only. Use test-net addresses and a fresh adapter on a disposable host."""
import hashlib
import http.client
import json
import os
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import tun_peer
from smoke import exact, question, require

WIN = os.name == "nt"
DEST = ("192.0.2.53", "2001:db8:18::53")


def dns(address, tcp):
    message = b"\x35\x72\x01\0\0\x01\0\0\0\0\0\0" + question("test.seoto.invalid")
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET,
                       socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((address, 53))
        if tcp:
            sock.sendall(struct.pack("!H", len(message)) + message)
            answer = exact(sock, int.from_bytes(exact(sock, 2), "big"))
        else:
            sock.send(message)
            answer = sock.recv(4096)
    require(answer[:2] == message[:2] and answer[6:8] == b"\0\1"
            and answer[-4:-2] == b"\xc6\x12", "no fake-IP response through native TUN")
    return answer[-4:]


def ipc(path):
    request = b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    if WIN:
        with open(path, "r+b", buffering=0) as pipe:
            pipe.write(request)
            buf = pipe.read(8192)
    else:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(3)
            sock.connect(path)
            sock.sendall(request)
            buf = sock.recv(8192)
    require(buf.startswith(b"HTTP/1.1 200") and b"seoto" in buf, "Verge IPC failed")


def run(exe, root, upstream, observed):
    secret = secrets.token_hex()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
    path = (r"\\.\pipe\verge-mihomo-" + secrets.token_hex(8)) if WIN else str(root / "verge.sock")
    env = os.environ.copy()
    if WIN:
        sid = subprocess.check_output(["powershell", "-NoProfile", "-Command",
            "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], text=True).strip()
        path = r"\\.\pipe\verge-mihomo-production-" + hashlib.sha256(sid.encode()).hexdigest()
        env["LISTEN_NAMEDPIPE_SDDL"] = f"D:P(A;;GA;;;{sid})(A;;GA;;;SY)(A;;GA;;;BA)"
    config = root / "config.yaml"
    config.write_text(f"""mode: rule
ipv6: true
mixed-port: 0
external-controller: 127.0.0.1:{port}
secret: "{secret}"
tun:
  enable: true
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  route-address: [192.0.2.53/32, 198.18.0.0/16, '2001:db8:18::53/128']
  dns-hijack: ['192.0.2.53:53', '[2001:db8:18::53]:53']
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-system-hosts: false
  nameserver: [127.0.0.1:9]
proxies:
  - name: LocalEcho
    type: socks5
    server: 127.0.0.1
    port: {upstream}
    udp: true
rules:
  - DST-PORT,18202,LocalEcho
  - MATCH,REJECT
""", encoding="utf-8")
    # Use the same filename and launch flags as the service. Explicit
    # --mihomo-compat would hide a broken basename detector.
    alpha = root / ("verge-mihomo-alpha.exe" if WIN else "verge-mihomo-alpha")
    shutil.copy2(exe,alpha)
    if WIN:
        shutil.copy2(Path(exe).with_name("wintun.dll"), root / "seoto-wintun-0.14.1.dll")
    args = [str(alpha), "-d", str(root), "-f", str(config),
            "-ext-ctl-pipe" if WIN else "-ext-ctl-unix", path]
    subprocess.run(args + ["-t"], check=True)
    child = subprocess.Popen(args, env=env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if WIN else 0)

    def api(method, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        try:
            conn.request(method, "/configs", body, {"Authorization": "Bearer " + secret,
                                                    "Content-Type": "application/json"})
            response = conn.getresponse()
            data = response.read()
            require(response.status in (200, 204), f"controller status {response.status}: {data[:200]}")
            return json.loads(data) if data else {}
        finally:
            conn.close()
    try:
        deadline = time.monotonic() + 40
        while True:
            require(child.poll() is None, "TUN failed to start")
            try:
                require(api("GET")["tun"]["enable"], "TUN not active")
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.15)
        for _ in range(2):
            ipc(path)
        print("PASS local Verge IPC", flush=True)
        # Wait for IPv6 duplicate address detection, then require all four paths.
        time.sleep(2)
        replies = set()
        for address in DEST:
            for tcp in (False, True):
                replies.add(dns(address, tcp))
                print("PASS", address, "TCP" if tcp else "UDP", flush=True)
        require(len(replies) == 1, "dual-stack mapping diverged")
        tun_peer.transfers(DEST, next(iter(replies)), observed)
        api("PATCH", '{"tun":{"enable":false}}')
        require(not api("GET")["tun"]["enable"], "failed to disable TUN")
        if sys.platform == "linux":
            for address in DEST:
                result = subprocess.check_output(["ip", "route", "list", "exact", address])
                require(not result, "route remains after shutdown")
        api("PATCH", '{"tun":{"enable":true}}')
        time.sleep(2)
        require(dns(DEST[0], False) in replies, "TUN restart lost DNS mapping")
        api("PATCH", '{"tun":{"enable":false}}')
        if WIN:
            result = subprocess.check_output(["powershell", "-NoProfile", "-Command",
                "Get-NetRoute -DestinationPrefix 192.0.2.53/32,2001:db8:18::53/128 -ErrorAction SilentlyContinue | Select-Object InterfaceIndex,DestinationPrefix; exit 0"])
            require(not result.strip(), "Windows TUN routes remain after shutdown")
        print("PASS device teardown and restart", flush=True)
    finally:
        if child.poll() is None:
            child.send_signal(signal.CTRL_BREAK_EVENT if WIN else signal.SIGTERM)
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
        require(child.returncode == 0, f"unexpected process exit {child.returncode}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="seoto-net-") as temp, tun_peer.peer(DEST) as (port, observed):
        run(str(Path(sys.argv[1]).resolve(strict=True)), Path(temp).resolve(), port, observed)
