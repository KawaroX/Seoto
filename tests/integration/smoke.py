#!/usr/bin/env python3
"""Offline loopback integration tests for Seoto. No installed profiles or routes.

Run from the repository root with python3 tests/integration/smoke.py [--seoto PATH].
The test starts a fresh process using a synthetic profile, local TCP/UDP
destinations, a mock DNS upstream and a controller with a throwaway secret.
"""
import argparse
import base64
import errno
import http.client
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

LOCAL = "127.0.0.1"
WAIT = 5
ALLOW = "allowed.seoto.test"
BLOCK = "blocked.seoto.test"


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def bound(scope, kind=socket.SOCK_STREAM, port=0):
    sock = scope.enter_context(socket.socket(type=kind))
    sock.settimeout(WAIT)
    sock.bind((LOCAL, port))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    return sock


def port_pair(scope):
    # TCP and UDP have separate ephemeral port spaces. Retry only a conflict
    # while reserving the pair, never a failed launch or proxy request.
    for attempt in range(32):
        with ExitStack() as pair:
            port = bound(pair).getsockname()[1]
            try:
                bound(pair, socket.SOCK_DGRAM, port)
            except OSError as err:
                if err.errno != errno.EADDRINUSE or attempt == 31:
                    raise
                continue
            scope.enter_context(pair.pop_all())
            return port


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        require(part, "premature EOF")
        data.extend(part)
    return bytes(data)


def connect(port):
    return socket.create_connection((LOCAL, port), timeout=WAIT)


def mock_dns(upstream, stop, seen):
    # Answer A for both hosts to make accidental DIRECT on BLOCK observable.
    upstream.settimeout(.1)
    while not stop.is_set():
        try:
            data, peer = upstream.recvfrom(4096)
        except socket.timeout:
            continue
        end = data.find(b"\0", 12) + 5
        if not 17 <= end <= len(data):
            continue
        seen.append(data[12:end].lower())
        ipv4 = data[end - 4:end] == b"\0\1\0\1"
        header = data[:2] + struct.pack("!5H", 0x8180, 1, int(ipv4), 0, 0)
        record = struct.pack("!HHHIH", 0xc00c, 1, 1, 300, 4) + socket.inet_aton(LOCAL)
        upstream.sendto(header + data[12:end] + (record if ipv4 else b""), peer)


def question(host):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in host.split("."))
    return labels + b"\0\0\1\0\1"


def resolve(port, host, tcp, *, expect_fake=True):
    request = secrets.token_bytes(2) + struct.pack("!5H", 0x100, 1, 0, 0, 0) + question(host)
    if tcp:
        with connect(port) as sock:
            sock.sendall(struct.pack("!H", len(request)) + request)
            packet = exact(sock, int.from_bytes(exact(sock, 2), "big"))
    else:
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(WAIT)
            sock.connect((LOCAL, port))
            sock.send(request)
            packet = sock.recv(4096)
    require(len(packet) >= len(request) + 16 and packet[:2] == request[:2]
            and packet[2] & 0x82 == 0x80 and not packet[3] & 15
            and packet[4:12] == struct.pack("!4H", 1, 1, 0, 0)
            and packet[12:len(request)] == request[12:]
            and packet[-14:-10] == b"\0\1\0\1" and packet[-6:-4] == b"\0\4",
            "invalid DNS A reply")
    address = packet[-4:]
    if expect_fake:
        require(address[:2] == b"\xc6\x12" and 4 <= int.from_bytes(address[2:], "big") < 65535,
                "expected an allocated 198.18/16 fake IP")
    return socket.inet_ntoa(address)


def endpoint(ip, port):
    return b"\1" + socket.inet_aton(ip) + struct.pack("!H", port)


def password_exchange(sock, password):
    sock.sendall(b"\5\1\2")
    require(exact(sock, 2) == b"\5\2", "SOCKS5 password negotiation failed")
    sock.sendall(b"\1\5seoto" + bytes([len(password)]) + password.encode())
    version, status = exact(sock, 2)
    require(version == 1, "invalid RFC 1929 response version")
    return status == 0


def basic(password):
    if password is None:
        return ""
    token = base64.b64encode(f"seoto:{password}".encode()).decode()
    return f"Proxy-Authorization: Basic {token}\r\n"


def socks(sock, command, target, password=None):
    if password is None:
        sock.sendall(b"\5\1\0")
        require(exact(sock, 2) == b"\5\0", "SOCKS5 greeting failed")
    else:
        require(password_exchange(sock, password), "valid SOCKS credentials rejected")
    sock.sendall(bytes([5, command, 0]) + target)
    return socks_response(sock, command)


def socks_response(sock, command, status=0):
    header = exact(sock, 4)
    require(header[:3] == bytes([5, status, 0]),
            f"SOCKS5 command {command} expected status {status}, got {header[1]}")
    require(header[3] in (1, 4), "non-IP SOCKS5 reply")
    ipv4 = header[3] == 1
    ip = socket.inet_ntop(socket.AF_INET if ipv4 else socket.AF_INET6, exact(sock, 4 if ipv4 else 16))
    return ip, int.from_bytes(exact(sock, 2), "big")


def check_socks_framing(proxy, origin):
    request = b"\5\1\0" + endpoint(LOCAL, origin.getsockname()[1])
    payload = b"\0\xff\5\1\0" + bytes(range(256))

    def partial(client, chunk):
        client.sendall(chunk)
        require(not select.select([client], [], [], .01)[0], "premature SOCKS5 response or EOF")

    for fragmented in (False, True):
        with connect(proxy) as client:
            if fragmented:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                partial(client, b"\5")
                partial(client, b"\2\2")
                client.sendall(b"\0")
            else:
                # NMETHODS = 255, with no-auth offered only at the very end.
                client.sendall(b"\5\xff" + bytes(range(1, 255)) + b"\0")
            require(exact(client, 2) == b"\5\0", "SOCKS5 failed to select the last method")
            if fragmented:
                partial(client, request[:1])
                partial(client, request[1:3])
                partial(client, request[3:6])
                partial(client, request[6:-1])
                client.sendall(request[-1:] + payload)
            else:
                client.sendall(request + payload)
            socks_response(client, 1)
            client.shutdown(socket.SHUT_WR)
            with origin.accept()[0] as server:
                server.settimeout(WAIT)
                require(exact(server, len(payload)) == payload and not server.recv(1),
                        "SOCKS5 lost, changed or duplicated the initial payload")

    for prefix, field in ((b"\4", "version"), (b"\5\1\1", "reserved byte"), (b"\5\1\0\2", "ATYP")):
        with connect(proxy) as client:
            client.sendall(b"\5\1\0")
            require(exact(client, 2) == b"\5\0", "SOCKS5 greeting failed")
            # Keep the write half open. An invalid prefix is conclusive even
            # when no more bytes are forthcoming from the client.
            client.settimeout(1)
            client.sendall(prefix)
            try:
                if field == "ATYP":
                    socks_response(client, 1, status=8)
                else:
                    require(not client.recv(1), f"unexpected reply to invalid SOCKS5 {field}")
            except ConnectionResetError:
                if field == "ATYP":
                    raise
            except socket.timeout as exc:
                raise AssertionError(f"SOCKS5 waited for data after invalid {field}") from exc
    require(not select.select([origin], [], [], 0)[0], "malformed SOCKS5 request reached origin")


def check_tcp(proxy, origin, host, http, password=None):
    port = origin.getsockname()[1]
    payload = b"seoto-start\0\xff" + bytes(range(256))
    with connect(proxy) as client:
        if http:
            authority = f"{host}:{port}"
            headers = (f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
                       f"{basic(password)}\r\n").encode()
            # Send the beginning of the tunnel before reading the HTTP reply.
            client.sendall(headers + payload)
            response = bytearray()
            while not response.endswith(b"\r\n\r\n"):
                require(len(response) < 8192, "oversize HTTP CONNECT headers")
                response.extend(exact(client, 1))
            require(response.split()[1] == b"200", "CONNECT request failed")
        else:
            socks(client, 1, endpoint(host, port), password)
            client.sendall(payload)
        with origin.accept()[0] as server:
            server.settimeout(WAIT)
            require(exact(server, len(payload)) == payload, "lost or altered initial payload")
            client.sendall(b"next")
            client.shutdown(socket.SHUT_WR)
            require(exact(server, 4) == b"next" and not server.recv(1), "half-close lost")
            server.sendall(payload[::-1])
            require(exact(client, len(payload)) == payload[::-1], "half-closed relay lost reply")


def check_http(proxy, origin):
    authority = f"{LOCAL}:{origin.getsockname()[1]}"
    with connect(proxy) as client:
        client.sendall((f"GET http://{authority}/check?v=1 HTTP/1.1\r\nHost: wrong.test\r\n"
                        "Connection: X-Test\r\nX-Test: drop\r\n"
                        "Proxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n").encode())
        with origin.accept()[0] as server:
            server.settimeout(WAIT)
            data = bytearray()
            while not data.endswith(b"\r\n\r\n"):
                require(len(data) < 8192, "oversize origin request")
                data.extend(exact(server, 1))
            require(data.startswith(b"GET /check?v=1 HTTP/1.1\r\n"), "wrong origin target")
            headers = data.lower()
            require(f"host: {authority}\r\n".encode() in headers, "incorrect forwarded Host")
            require(b"x-test" not in headers and b"proxy-authorization" not in headers,
                    "proxy credentials or connection-level header reached origin")
            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nyes")
        response = http.client.HTTPResponse(client)
        response.begin()
        require(response.status == 200 and response.read() == b"yes", "wrong HTTP response")
        response.close()


def check_udp(proxy, origin):
    with connect(proxy) as control, socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(WAIT)
        client.bind((LOCAL, 0))
        ip, port = socks(control, 3, endpoint("0.0.0.0", 0))
        require(ip in ("0.0.0.0", LOCAL, "::") and port != 0, "unsafe UDP relay endpoint")
        client.connect((LOCAL, port))
        addr = endpoint(*origin.getsockname())
        for payload in (b"udp-1", bytes(range(256)) * 3):
            client.send(b"\0\0\0" + addr + payload)
            received, peer = origin.recvfrom(4096)
            require(received == payload and peer[0] == LOCAL, "UDP origin payload mismatch")
            origin.sendto(payload[::-1], peer)
            require(client.recv(4096) == b"\0\0\0" + addr + payload[::-1], "UDP reply mismatch")


def check_refusal(proxy, origin, host):
    with connect(proxy) as client:
        authority = f"{host}:{origin.getsockname()[1]}"
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        try:
            reply = client.recv(4096)
        except ConnectionResetError:
            reply = b""
        if reply:
            require(reply.startswith(b"HTTP/") and reply.split()[1][:1] in (b"4", b"5"),
                    "CONNECT accepted a rejected target")
        require(not select.select([origin], [], [], .05)[0], "REJECT dialed the local target")


def check_credentials(proxy, origin, password):
    authority = f"{LOCAL}:{origin.getsockname()[1]}"
    for invalid in (None, "wrong"):
        with connect(proxy) as client:
            client.sendall((f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
                            f"{basic(invalid)}\r\n").encode())
            expected = b" 407" if invalid is None else b" 403"
            require(exact(client, 12).endswith(expected), "incorrect CONNECT authentication response")
    with connect(proxy) as client:
        client.sendall(b"\5\1\0")
        require(exact(client, 2) == b"\5\xff", "unauthenticated SOCKS5 accepted")
    with connect(proxy) as client:
        require(not password_exchange(client, "wrong"), "invalid SOCKS credentials accepted")
    require(not select.select([origin], [], [], .05)[0], "unauthenticated request reached origin")
    check_tcp(proxy, origin, LOCAL, http=True, password=password)
    check_tcp(proxy, origin, LOCAL, http=False, password=password)


def check_auth(proxy, controller, secret):
    with connect(proxy) as client:
        client.sendall(b"\5\1\x7f")
        require(exact(client, 2) == b"\5\xff", "invalid SOCKS authentication accepted")
    for token in (None, "wrong", secret):
        conn = http.client.HTTPConnection(LOCAL, controller, timeout=WAIT)
        try:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            conn.request("GET", "/version", headers=headers)
            response = conn.getresponse()
            if token == secret:
                require(response.status == 200 and json.loads(response.read()).get("version"),
                        "valid controller token did not return version")
            else:
                require(response.status in (401, 403), "controller authentication bypassed")
        finally:
            conn.close()


@contextmanager
def launch(binary, upstream, secret, password=None):
    with tempfile.TemporaryDirectory(prefix="seoto-smoke-") as root, tempfile.TemporaryFile() as log:
        with ExitStack() as ports:
            proxy, dns, controller = port_pair(ports), port_pair(ports), bound(ports).getsockname()[1]
            config = Path(root) / "smoke.yaml"
            users = json.dumps([f"seoto:{password}"] if password is not None else [])
            config.write_text(f"""mixed-port: {proxy}
allow-lan: false
bind-address: {LOCAL}
authentication: {users}
mode: rule
ipv6: false
external-controller: {LOCAL}:{controller}
secret: "{secret}"
dns:
  enable: true
  listen: {LOCAL}:{dns}
  ipv6: false
  use-system-hosts: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: ["{LOCAL}:{upstream}"]
  direct-nameserver: ["{LOCAL}:{upstream}"]
  proxy-server-nameserver: ["{LOCAL}:{upstream}"]
rules:
  - DOMAIN,{BLOCK},REJECT
  - DOMAIN,{ALLOW},DIRECT
  - IP-CIDR,198.18.0.0/16,REJECT,no-resolve
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
  - MATCH,REJECT
""")
        env = {"HOME": root, "PATH": os.defpath}
        if os.name == "nt":
            # Winsock expands %SystemRoot% when loading its service providers.
            # Keep the test independent of the user's profile and proxy settings.
            system = os.environ["SystemRoot"]
            env.update(SystemRoot=system, WINDIR=system, USERPROFILE=root,
                       TEMP=root, TMP=root, PATH=os.path.join(system, "System32"))
        child = subprocess.Popen([str(binary), "-f", str(config)], cwd=root,
                                 env=env,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + WAIT
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    with connect(proxy), connect(controller), connect(dns):
                        break
                except ConnectionRefusedError:
                    time.sleep(.02)
            else:
                raise RuntimeError(f"core failed to start, status {child.returncode}")
            yield proxy, dns, controller
            require(child.poll() is None, "core exited unexpectedly")
        except Exception:
            log.seek(0)
            detail = log.read().decode(errors="replace").replace(secret, "<redacted>")
            if password:
                detail = detail.replace(password, "<redacted>")
            print(detail[-1500:], file=sys.stderr)
            raise
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seoto", type=Path, default=Path("target/release/seoto"))
    args = cli.parse_args()
    binary = args.seoto.resolve(strict=True)
    secret = secrets.token_hex(16)
    with ExitStack() as resources:
        tcp = bound(resources)
        udp = bound(resources, socket.SOCK_DGRAM)
        upstream = bound(resources, socket.SOCK_DGRAM)
        stop, seen = threading.Event(), []
        thread = threading.Thread(target=mock_dns, args=(upstream, stop, seen), daemon=True)
        thread.start()
        resources.callback(thread.join, 1)
        resources.callback(stop.set)
        with launch(binary, upstream.getsockname()[1], secret) as (proxy, dns, controller):
            check_auth(proxy, controller, secret)
            print("PASS controller authentication and SOCKS method rejection")
            check_http(proxy, tcp)
            print("PASS absolute HTTP request, origin Host and credential stripping")
            check_tcp(proxy, tcp, LOCAL, http=True)
            check_tcp(proxy, tcp, LOCAL, http=False)
            print("PASS CONNECT with buffered payload, SOCKS5 TCP and half-closes")
            check_socks_framing(proxy, tcp)
            print("PASS SOCKS5 maximum methods, split frames, initial payload and malformed prefixes")
            check_udp(proxy, udp)
            print("PASS SOCKS5 UDP ASSOCIATE and repeated datagrams")
            allowed = resolve(dns, ALLOW, tcp=False)
            blocked = resolve(dns, BLOCK, tcp=True)
            require(allowed != blocked and resolve(dns, ALLOW, tcp=True) == allowed
                    and resolve(dns, BLOCK, tcp=False) == blocked, "unstable fake IPs")
            require(not seen, "fake-IP synthesis sent an upstream query")
            print("PASS UDP and TCP DNS share stable fake-IP mappings")
            check_refusal(proxy, tcp, BLOCK)
            check_refusal(proxy, tcp, blocked)
            require(not seen, "REJECT resolved a blocked domain upstream")
            check_tcp(proxy, tcp, allowed, http=False)
            require(question(ALLOW) in seen, "fake-IP DIRECT did not resolve the original name")
            print("PASS fake-IP reverse lookup, DIRECT and REJECT routing")
        password = secrets.token_hex(12)
        with launch(binary, upstream.getsockname()[1], secret, password) as (proxy, _, _):
            check_credentials(proxy, tcp, password)
            print("PASS HTTP Basic and SOCKS5 username/password success and rejection")


if __name__ == "__main__":
    main()
