"""Independent local XHTTP and SSH peers. Does not read any real profile."""
import asyncio
from contextlib import asynccontextmanager, AsyncExitStack
import datetime
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import uuid

import asyncssh
import h2.config
import h2.connection
import h2.events
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from smoke import require

LOCAL = "127.0.0.1"
PAYLOAD = b"seoto-transfer-" + os.urandom(1800)
NODE = uuid.uuid4()


def port(kind=socket.SOCK_STREAM):
    with socket.socket(type=kind) as listener:
        listener.bind((LOCAL, 0))
        return listener.getsockname()[1]


@asynccontextmanager
async def core(exe, node):
    with tempfile.TemporaryDirectory() as folder:
        mixed = port()
        profile = {"mixed-port": mixed, "mode": "rule", "proxies": [dict(node, name="Fixture")],
                   "rules": ["MATCH,Fixture"]}
        config = Path(folder) / "fixture.yaml"
        config.write_text(json.dumps(profile), encoding="utf-8")
        proc = await asyncio.create_subprocess_exec(exe, "-f", str(config), "-d", folder,
                        "--no-probes", "--verbose", stdout=asyncio.subprocess.DEVNULL)
        try:
            for _ in range(200):
                require(proc.returncode is None, "failed to load fixture")
                try:
                    _, writer = await asyncio.open_connection(LOCAL, mixed)
                    writer.close()
                    break
                except OSError:
                    await asyncio.sleep(.025)
            else:
                raise TimeoutError("mixed listener")
            yield mixed
        finally:
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()


async def exchange(proxy, fail=False):
    incoming, outgoing = await asyncio.open_connection(LOCAL, proxy)
    try:
        outgoing.write(b"\x05\x01\x00")
        require(await incoming.readexactly(2) == b"\x05\x00", "SOCKS greeting")
        outgoing.write(b"\x05\x01\x00\x01\xc0\x00\x02\x22\x01\xbb")
        result = await incoming.readexactly(4)
        require((result[1] != 0) == fail, f"unexpected SOCKS reply {result!r}")
        if fail:
            return
        await incoming.readexactly(6 if result[3] == 1 else 18)
        outgoing.write(PAYLOAD)
        require(await incoming.readexactly(len(PAYLOAD)) == PAYLOAD, "wrong peer data")
    finally:
        outgoing.close()
        await outgoing.wait_closed()


class Fixture:
    def __init__(self, mode):
        self.requests = []
        self.mode = mode
        self.data = bytearray()
        self.reply = None

    def head(self, headers, send, label):
        method, path = headers[":method"], headers[":path"]
        host = headers.get(":authority", headers.get("host"))
        self.requests.append((method, path, host, label, headers.get("x-fixture")))
        if method == "GET" or self.mode == "stream-one":
            self.reply = send
            self.respond()
        else:
            send(b"")

    def body(self, data):
        self.data.extend(data)
        self.respond()

    def respond(self):
        if self.reply and self.data.endswith(PAYLOAD):
            callback, self.reply = self.reply, None
            callback(b"\0\0" + PAYLOAD)

    def check(self):
        require(self.data[:17] == b"\0" + NODE.bytes and self.data.endswith(PAYLOAD), "VLESS framing")
        if self.mode == "stream-one":
            require(self.requests == [("POST", "/up/", "up.test", "up", "post")], "unexpected stream-one")
            return
        gets = [r for r in self.requests if r[0] == "GET"]
        posts = [r for r in self.requests if r[0] == "POST"]
        require(len(gets) == 1 and posts, "missing split request")
        session = gets[0][1].split("/")[-1]
        uuid.UUID(session)
        require(gets == [("GET", "/down/" + session, "down.test", "down", "get")], "wrong downlink")
        for i, p in enumerate(posts):
            path = "/up/" + session + (f"/{i}" if self.mode == "packet-up" else "")
            require(p == ("POST", path, "up.test", "up", "post"), "wrong upload path or destination")

    async def h1(self, reader, writer, label):
        try:
            while not reader.at_eof():
                line = await reader.readline()
                if not line:
                    return
                method, path, _ = line.decode().split()
                headers = {":method": method, ":path": path}
                while (line := await reader.readline()) not in (b"", b"\r\n"):
                    k, v = line.decode().split(":", 1)
                    headers[k.lower()] = v.strip()

                def send(data):
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(data)).encode()
                                 + b"\r\n\r\n" + data)
                self.head(headers, send, label)
                if method == "GET":
                    await reader.read()
                    return
                if headers.get("transfer-encoding") == "chunked":
                    while line := await reader.readline():
                        n = int(line, 16)
                        if not n:
                            return
                        self.body(await reader.readexactly(n))
                        await reader.readexactly(2)
                else:
                    self.body(await reader.readexactly(int(headers["content-length"])))
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def h2(self, reader, writer, label):
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding="ascii"))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        try:
            while data := await reader.read(65536):
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        def send(data, sid=event.stream_id):
                            conn.send_headers(sid, [(":status", "200")], end_stream=not data)
                            if data:
                                conn.send_data(sid, data, end_stream=True)
                            writer.write(conn.data_to_send())
                        self.head(dict(event.headers), send, label)
                    elif isinstance(event, h2.events.DataReceived):
                        conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                        self.body(event.data)
                writer.write(conn.data_to_send())
        except ConnectionError:
            pass
        finally:
            writer.close()

    async def listen(self, stack, alpn, label):
        if alpn != "h3":
            handler = self.h1 if alpn == "http/1.1" else self.h2
            server = await asyncio.start_server(lambda r, w: handler(r, w, label), LOCAL, 0)
            await stack.enter_async_context(server)
            return server.sockets[0].getsockname()[1]
        fixture = self

        class Protocol(QuicConnectionProtocol):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.http = H3Connection(self._quic)

            def quic_event_received(self, event):
                for item in self.http.handle_event(event):
                    if isinstance(item, HeadersReceived):
                        def send(data, sid=item.stream_id):
                            self.http.send_headers(sid, [(b":status", b"200")], end_stream=not data)
                            if data:
                                self.http.send_data(sid, data, end_stream=True)
                            self.transmit()
                        fixture.head({k.decode():v.decode() for k,v in item.headers}, send, label)
                    elif isinstance(item, DataReceived):
                        fixture.body(item.data)

        config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test.invalid")])
        now = datetime.datetime.now(datetime.timezone.utc)
        config.certificate = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
                              .public_key(key.public_key()).serial_number(x509.random_serial_number())
                              .not_valid_before(now-datetime.timedelta(minutes=1))
                              .not_valid_after(now+datetime.timedelta(hours=1)).sign(key, hashes.SHA256()))
        config.private_key = key
        udp = port(socket.SOCK_DGRAM)
        server = await serve(LOCAL, udp, configuration=config, create_protocol=Protocol)
        stack.callback(server.close)
        return udp


async def xhttp(exe, mode, up, down):
    peer = Fixture(mode)
    async with AsyncExitStack() as stack:
        uplink = await peer.listen(stack, up, "up")
        opts = {"mode":mode, "host":"up.test", "headers":{"x-fixture":"post"}, "path":"/up"}
        if down:
            downlink = await peer.listen(stack, down, "down")
            opts["download-settings"] = {"server":LOCAL, "port":downlink, "alpn":[down],
                "tls":down=="h3", "path":"/down","host":"down.test","headers":{"x-fixture":"get"}}
        node = {"type":"vless", "server":LOCAL, "port":uplink, "uuid":str(NODE),
                "network":"xhttp", "alpn":[up], "tls":up=="h3","servername":"test.invalid",
                "skip-cert-verify":True, "xhttp-opts":opts}
        async with core(exe, node) as proxy:
            await asyncio.wait_for(exchange(proxy), 10)
            peer.check()
    print("PASS XHTTP", mode, up, down or "(same stream)", flush=True)


async def ssh(exe):
    server_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    seen = []

    class Server(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True
        def public_key_auth_supported(self):
            return True
        def validate_password(self, username, password):
            return username == "test" and password == "fixture"
        def validate_public_key(self, username, key):
            return username == "test" and key == client_key.convert_to_public()
        def connection_requested(self, host, port, origin, origin_port):
            require((host,port) == ("192.0.2.34",443), "wrong SSH target")
            seen.append(host)
            async def echo(reader,writer):
                writer.write(await reader.readexactly(len(PAYLOAD)))
                writer.close()
            return echo

    async with await asyncssh.create_server(Server, LOCAL, 0, server_host_keys=[server_key], encoding=None) as server:
        node = {"type":"ssh","server":LOCAL,"port":server.get_port(),"username":"test",
                "host-key":[server_key.export_public_key().decode()],"password":"fixture"}
        async with core(exe, node) as proxy:
            await asyncio.wait_for(asyncio.gather(exchange(proxy),exchange(proxy)), 10)
        del node["password"]
        node["private-key"] = client_key.export_private_key().decode()
        async with core(exe, node) as proxy:
            await asyncio.wait_for(exchange(proxy), 10)
        node["host-key"] = [client_key.export_public_key().decode()]
        async with core(exe, node) as proxy:
            await asyncio.wait_for(exchange(proxy, True), 10)
        require(len(seen) == 3, "unexpected number of direct-tcpip requests")
    print("PASS SSH password, concurrent channels, inline key and rejection of wrong host key")


async def main(exe):
    for mode in ("stream-one","stream-up","packet-up"):
        for up,down in ([("http/1.1",None)] if mode=="stream-one" else
                       [(a,b) for a in ("http/1.1","h2","h3") for b in ("http/1.1","h2","h3")]):
            await xhttp(exe, mode, up, down)
    await ssh(exe)


if __name__ == "__main__":
    asyncio.run(main(str(Path(sys.argv[1]).resolve(strict=True))))
