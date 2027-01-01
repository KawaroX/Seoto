#!/usr/bin/env python3
"""Exercise named listeners and sub-rules with disposable loopback sockets."""
import argparse
from contextlib import ExitStack, contextmanager
import http.client
import json
from pathlib import Path
import select
import socket
import sys
import tempfile

sys.dont_write_bytecode = True
from controller_check import Controller, eventually, exchange, refusing
from smoke import (LOCAL, WAIT, basic, bound, check_http, check_tcp, connect, endpoint,
                   exact, password_exchange, require, socks)


GLOBAL = "inherited-test"
PRIVATE = "listener-test"
ROTATED = "rotated-test"


def number(sock):
    return sock.getsockname()[1]


def consecutive(stack):
    for _ in range(64):
        with ExitStack() as pair:
            lo = number(bound(pair))
            if lo == 65535:
                continue
            try:
                bound(pair, port=lo + 1)
            except OSError:
                continue
            stack.enter_context(pair.pop_all())
            return lo, lo + 1
    raise RuntimeError("no adjacent loopback ports available")


def udp_origin(stack):
    # Routing guards compare destination port numbers across both protocols.
    # Keep the TCP counterpart unavailable to the listener port allocator.
    for _ in range(64):
        with ExitStack() as pair:
            port = number(bound(pair))
            try:
                echo = bound(pair, socket.SOCK_DGRAM, port)
            except OSError:
                continue
            stack.enter_context(pair.pop_all())
            return echo
    raise RuntimeError("no loopback UDP target available")


def http_request(origin, password):
    authority = f"{LOCAL}:{number(origin)}"
    return (f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            f"{basic(password)}\r\n").encode()


def request(client, origin, password):
    client.sendall(http_request(origin, password))
    response = http.client.HTTPResponse(client)
    response.begin()
    response.close()
    return response.status


@contextmanager
def tunnel(port, origin, password, http=False):
    with connect(port) as client:
        if http:
            require(request(client, origin, password) == 200, "CONNECT failed")
        else:
            socks(client, 1, endpoint(*origin.getsockname()), password)
        with origin.accept()[0] as remote:
            remote.settimeout(WAIT)
            exchange((client, remote))
            yield client, remote


def incompatible(port, data):
    with connect(port) as client:
        try:
            client.sendall(data)
            require(not client.recv(1), "single-protocol listener accepted another protocol")
        except (ConnectionResetError, BrokenPipeError):
            pass


def denied(port, origin, password, status):
    with connect(port) as client:
        require(request(client, origin, password) == status, f"expected HTTP {status}")


def reject_password(port, password):
    with connect(port) as client:
        require(not password_exchange(client, password), "wrong listener password accepted")


def reject_command(port, origin=None, password=None):
    with connect(port) as client:
        if password:
            require(password_exchange(client, password), "listener password rejected")
        else:
            client.sendall(b"\x05\x01\x00")
            require(exact(client, 2) == b"\x05\x00", "guest authentication failed")
        if origin is None:
            client.sendall(b"\x05\x03\x00" + endpoint("0.0.0.0", 0))
            require(exact(client, 3) == b"\x05\x07\x00", "udp: false allowed ASSOCIATE")
        else:
            client.sendall(b"\x05\x01\x00" + endpoint(*origin.getsockname()))
            require(exact(client, 3) == b"\x05\x05\x00", "sub-rule did not reject CONNECT")


def metadata(c, client, origin, name, port, user, kind, rule, payload,
             *, proxy="", sub="", network="tcp"):
    rows = [row for row in c.api("/connections")["connections"]
            if row["metadata"]["network"] == network
            and row["metadata"]["sourcePort"] == str(number(client))
            and row["metadata"]["destinationPort"] == str(number(origin))]
    require(len(rows) == 1, f"{name} {network} flow not tracked uniquely")
    row = rows[0]
    require(row["chains"] == ["DIRECT"], "wrong connection chain")
    require((row["rule"], row["rulePayload"]) == (rule, payload), "wrong rule trace")
    expected = dict(type=kind, inboundIP=LOCAL, inboundName=name, inboundPort=str(port),
                    inboundUser=user, specialProxy=proxy, specialRules=sub)
    wrong = [key for key, value in expected.items() if row["metadata"].get(key) != value]
    require(not wrong, f"{name} {network} metadata mismatch for {wrong}")


@contextmanager
def associate(port, password):
    with connect(port) as control, socket.socket(type=socket.SOCK_DGRAM) as client:
        client.bind((LOCAL, 0))
        client.settimeout(WAIT)
        ip, relay = socks(control, 3, endpoint(*client.getsockname()), password)
        require(ip == LOCAL and relay, "unexpected UDP relay address")
        client.connect((LOCAL, relay))
        yield client


def udp_prefix(origin):
    return b"\0\0\0" + endpoint(*origin.getsockname())


def datagram(client, origin, body):
    prefix = udp_prefix(origin)
    client.send(prefix + body)
    data, peer = origin.recvfrom(4096)
    require(data == body and peer[0] == LOCAL, "wrong or stale UDP request")
    origin.sendto(b"answer", peer)
    require(client.recv(4096) == prefix + b"answer", "wrong UDP reply")


def udp(c, port, origin, payload):
    with associate(port, PRIVATE) as client:
        datagram(client, origin, b"datagram")
        metadata(c, client, origin, "private", port, "seoto", "Socks5", "DstPort",
                 payload, sub="alternate", network="udp")


def rotate_udp(c, port, first, second, listeners):
    with associate(port, ROTATED) as old:
        datagram(old, first, b"before")
        # Change only the password. Both destinations are allowed in both
        # generations, but the old association never contacted the second one.
        c.api("/configs", "PATCH", {"listeners": listeners}, 204)
        try:
            old.send(udp_prefix(second) + b"stale")
        except ConnectionRefusedError:
            pass  # An implementation may also retire the UDP socket entirely.
        with associate(port, PRIVATE) as fresh:
            datagram(fresh, second, b"fresh")
        require(not select.select([second], [], [], .25)[0],
                "a revoked UDP association reached a new destination")
    print("PASS previous SOCKS5 UDP credentials cannot open a new route after rotation")


def run(binary, root, scope):
    main = bound(scope)
    alternate = bound(scope)
    echo = udp_origin(scope)
    second = udp_origin(scope)
    upstream = bound(scope, socket.SOCK_DGRAM)
    with ExitStack() as reserved:
        web = consecutive(reserved)
        private = [number(bound(reserved)) for _ in range(2)]
        guest = [number(bound(reserved)) for _ in range(2)]
        c = Controller(root, upstream)
    listeners = [
        dict(name="web", type="http", listen=LOCAL, port=f"{web[0]}-{web[1]}", rule="absent"),
        dict(name="private", type="socks", port=",".join(map(str, private)), rule="alternate",
             users=[dict(username="seoto", password=PRIVATE)]),
        dict(name="guest", type="mixed", port="/".join(map(str, guest)), proxy="DIRECT",
             users=[], udp=False),
    ]
    base = c.profile(c.mixed, "unused").split("proxy-providers:", 1)[0]
    payload = f"{number(alternate)}/{number(echo)}"
    alternate_rules = {"alternate": [f"DST-PORT,{payload},DIRECT", "MATCH,REJECT"]}
    profile = base + f"""authentication: ["seoto:{GLOBAL}"]
listeners: {json.dumps(listeners)}
sub-rules: {json.dumps(alternate_rules)}
rules:
  - DST-PORT,{number(main)},DIRECT
  - MATCH,REJECT
"""
    c.config.write_text(profile)
    with c.launch(binary):
        denied(c.mixed, alternate, GLOBAL, 502)
        for port in web:
            incompatible(port, b"\x05\x01\x02")
            denied(port, main, None, 407)
            denied(port, main, PRIVATE, 403)
            denied(port, alternate, GLOBAL, 502)
            with tunnel(port, main, GLOBAL, http=True) as pair:
                metadata(c, pair[0], main, "web", port, "seoto", "HTTPS",
                         "DstPort", str(number(main)), sub="absent")
        print("PASS HTTP range, inherited authentication and missing sub-rule fallback")

        # The default and named listeners all bind 127.0.0.1 in this test.
        # A denied peer must be rejected even if it also skips global auth.
        c.api("/configs","PATCH",{"skip-auth-prefixes":["127.0.0.0/8"],
                                 "find-process-mode":"off"},204)
        with tunnel(web[0],main,None,http=True) as pair:
            metadata(c,pair[0],main,"web",web[0],"","HTTPS","DstPort",
                     str(number(main)),sub="absent")
        with tunnel(c.mixed,main,None):
            pass
        reject_password(private[0], GLOBAL)
        c.api("/configs","PATCH",{"allow-lan":True, "lan-allowed-ips":["127.0.0.0/8"],
                                 "lan-disallowed-ips":["127.0.0.1/32"],
                                 "listeners":[dict(item, listen=LOCAL) for item in listeners]},204)
        incompatible(web[0],http_request(main,GLOBAL))
        incompatible(c.mixed,bytes((5,1,0)))
        c.api("/configs","PATCH",{"lan-disallowed-ips":[], "skip-auth-prefixes":[],
                                "find-process-mode":"strict","allow-lan":False},204)
        denied(web[0],main,None,407)
        c.api("/configs","PATCH",{"lan-disallowed-ips":["not-a-cidr"]},400)
        require(c.api("/configs")["find-process-mode"]=="strict","bad process mode after rollback")
        print("PASS LAN denial precedence, inherited skip-auth and malformed CIDR rollback")

        for port in private:
            incompatible(port, http_request(alternate, PRIVATE))
            reject_password(port, GLOBAL)
            reject_command(port, main, PRIVATE)
            with tunnel(port, alternate, PRIVATE) as pair:
                metadata(c, pair[0], alternate, "private", port, "seoto", "Socks5",
                         "DstPort", payload, sub="alternate")
        udp(c, private[1], echo, payload)
        print("PASS SOCKS multi-port, local authentication, sub-rules and UDP metadata")

        for port in guest:
            check_http(port, alternate)
            reject_command(port)
            for http in (True, False):
                with tunnel(port, alternate, None, http) as pair:
                    metadata(c, pair[0], alternate, "guest", port, "", "HTTPS" if http else "Socks5",
                             "Listener", "guest", proxy="DIRECT")
        print("PASS mixed multi-port, users: [], forced proxy and disabled UDP")

        with tunnel(private[0], alternate, PRIVATE) as active:
            bad = profile.replace('"proxy": "DIRECT"', '"proxy": "undefined"')
            c.api("/configs", "PUT", {"payload": bad}, 400)
            rotated = dict(listeners[1], users=[dict(username="seoto", password=ROTATED)])
            moved = dict(listeners[0], port=c.moved)
            changed = [moved, rotated, listeners[2]]
            blocked = changed + [dict(name="busy", type="http", port=number(main))]
            c.api("/configs", "PATCH", {"listeners": blocked}, 400)
            require(refusing(c.moved), "failed reload left a staged listener open")
            check_tcp(web[0], main, LOCAL, True, GLOBAL)
            reject_password(private[0], ROTATED)
            check_tcp(private[0], alternate, LOCAL, False, PRIVATE)
            exchange(active)
            c.api("/configs", "PATCH", {"listeners": changed, "sub-rules": {
                "alternate": ["NETWORK,UDP,DIRECT", f"DST-PORT,{number(main)},DIRECT",
                              "MATCH,REJECT"]}}, 204)
            eventually(lambda: all(refusing(port) for port in web), "old range still active")
            check_tcp(c.moved, main, LOCAL, True, GLOBAL)
            reject_password(private[0], PRIVATE)
            reject_command(private[0], alternate, ROTATED)
            check_tcp(private[0], main, LOCAL, False, ROTATED)
            exchange(active)
        print("PASS failed reload rollback, listener migration, credential and sub-rule changes")
        rotate_udp(c, private[1], echo, second, [moved, listeners[1], listeners[2]])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seoto", type=Path, default=Path("target/release/seoto"))
    binary = parser.parse_args().seoto.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir="/tmp") as root, ExitStack() as scope:
        run(binary, Path(root).resolve(), scope)


if __name__ == "__main__":
    main()
