"""Isolated SOCKS5 echo peer for TUN integration tests. Never connects to a target."""

import ipaddress
import secrets
import socket
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from smoke import exact, require

PORT = 18202
LOCAL = "127.0.0.1"


def address(sock, kind):
    if kind == 3:
        host = exact(sock, exact(sock, 1)[0]).decode("ascii")
    else:
        require(kind in (1, 4), "invalid SOCKS5 destination")
        host = str(ipaddress.ip_address(exact(sock, 4 if kind == 1 else 16)))
    return host, struct.unpack("!H", exact(sock, 2))[0]


def serve(conn, whitelist, observed, stop):
    with conn:
        conn.settimeout(6)
        version, count = exact(conn, 2)
        require(version == 5 and 0 in exact(conn, count), "SOCKS5 methods")
        conn.sendall(b"\5\0")
        version, command, reserved, atype = exact(conn, 4)
        require(version == 5 and reserved == 0, "SOCKS5 header")
        host, port = address(conn, atype)
        reply = b"\5\0\0\1" + socket.inet_aton(LOCAL)
        if command == 1:
            require(host in whitelist and port == PORT, "wrong TUN TCP destination")
            observed.add(("tcp", host))
            conn.sendall(reply + b"\0\0")
            while True:
                try:
                    data = conn.recv(16384)
                except ConnectionResetError:
                    # A TUN teardown can reset the upstream after the client has
                    # validated both replies. Missing replies fail transfers().
                    return
                if not data:
                    return
                conn.sendall(data)
        require(command == 3, "unexpected SOCKS5 command")
        with socket.socket(type=socket.SOCK_DGRAM) as relay:
            relay.bind((LOCAL, 0))
            conn.sendall(reply + struct.pack("!H", relay.getsockname()[1]))
            relay.settimeout(0.15)
            while not stop.is_set():
                try:
                    frame, src = relay.recvfrom(65535)
                except TimeoutError:
                    continue
                require(frame[:3] == b"\0\0\0", "SOCKS5 UDP prefix")
                if frame[3] == 3:
                    end = 5 + frame[4]
                    host = frame[5:end].decode("ascii")
                else:
                    end = 8 if frame[3] == 1 else 20
                    host = str(ipaddress.ip_address(frame[4:end]))
                require(
                    host in whitelist and frame[end : end + 2] == struct.pack("!H", PORT),
                    "wrong TUN UDP destination",
                )
                observed.add(("udp", host))
                relay.sendto(frame, src)


@contextmanager
def peer(destinations):
    observed, tasks = set(), []
    stop = threading.Event()
    whitelist = set(destinations) | {"test.seoto.invalid"}
    with ThreadPoolExecutor(max_workers=12) as pool, socket.socket() as sock:
        sock.bind((LOCAL, 0))
        sock.listen(10)
        sock.settimeout(0.15)

        def accept():
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                tasks.append(pool.submit(serve, conn, whitelist, observed, stop))

        acceptor = pool.submit(accept)
        try:
            yield sock.getsockname()[1], observed
        finally:
            stop.set()
            acceptor.result(timeout=2)
            for task in tasks:
                task.result(timeout=8)


def transfers(destinations, fake, observed):
    for dest, expected in [
        *((addr, addr) for addr in destinations),
        (socket.inet_ntoa(fake), "test.seoto.invalid"),
    ]:
        family = socket.AF_INET6 if ":" in dest else socket.AF_INET
        for typ, label in [(socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")]:
            with socket.socket(family, typ) as sock:
                sock.settimeout(6)
                sock.connect((dest, PORT))
                for size in [32, 65536] if label == "tcp" else [19, 1100]:
                    block = secrets.token_bytes(size)
                    sock.sendall(block)
                    reply = exact(sock, size) if label == "tcp" else sock.recv(65535)
                    require(reply == block, "TUN payload differs")
                require((label, expected) in observed, "wrong destination delivered to peer")
                print("PASS TUN", label, expected, flush=True)
