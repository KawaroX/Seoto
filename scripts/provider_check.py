#!/usr/bin/env python3
"""Test refresh, invalid responses and offline reuse using a loopback origin."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import socket
import tempfile
import threading
from controller_check import Controller, bound, LOCAL, require, tunnel, exchange


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):
        pass

    def do_GET(self):
        self.server.count += 1
        if self.headers.get("X-Local-Test") != "expected":
            self.send_error(400)
            return
        data = self.server.body.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seoto",type=Path,default=Path("target/release/seoto"))
    binary=cli.parse_args().seoto.resolve(strict=True)
    with ExitStack() as stack:
        root=Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))).resolve()
        origin=bound(stack)
        c=Controller(root, bound(stack,socket.SOCK_DGRAM))
        server=stack.enter_context(ThreadingHTTPServer((LOCAL,0),Handler))
        server.body="proxies: [{name: one, type: socks5, server: 127.0.0.1, port: 10080}]"
        server.count=0
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        stack.callback(server.shutdown)
        source=f"""type: http
    url: http://127.0.0.1:{server.server_port}/nodes
    interval: 3600
    header:
      X-Local-Test: [expected]"""
        c.config.write_text(c.profile(c.mixed, "first").replace("type: file\n    path: nodes.yaml",source))
        (root/"blocked.txt").write_text("bad.seoto.test\n")
        endpoint="/providers/proxies/local"
        def chosen():
            return c.api("/proxies/subscription")["now"]
        with c.launch(binary),tunnel(c.mixed,origin) as pair:
            require(chosen()=="one" and server.count==1,"HTTP bootstrap failed")
            server.body=server.body.replace("one","two")
            c.api(endpoint,"PUT",status=204)
            require(chosen()=="two" and server.count==2,"refresh did not replace the node")
            exchange(pair)
            server.body="proxies: [{name: invalid, type: unsupported}]"
            c.api(endpoint,"PUT",status=503)
            require(chosen()=="two" and server.count==3,"malformed provider displaced valid group")
            exchange(pair)
            c.api("/configs","PATCH",{"tcp-concurrent":True},204)
            require(c.api("/configs")["tcp-concurrent"],"TCP concurrent patch ignored")
            exchange(pair)
            c.api("/configs","PUT",{"path":str(root.parent/"unrelated.yaml")},400)
            exchange(pair)
        with c.launch(binary):
            require(chosen()=="two" and server.count==3, "last good cache was lost")
        print("PASS HTTP subscription header, refresh, invalid rollback, retained tunnel and cache restart")


if __name__=="__main__":
    main()
