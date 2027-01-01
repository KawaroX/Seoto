#!/usr/bin/env python3
"""Send one HTTPS 204 request per transport combination from the active Verge profile.

Uses macOS Ruby for safe YAML loading. No controller, TUN, subscription fetch,
or system proxy changes. The core runs in a private temporary directory for
each case. Output contains protocol labels, anonymous case numbers and status.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

PROFILE = (Path.home() / "Library/Application Support" /
           "io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
BINARY = Path(__file__).resolve().parents[1] / "target/release/seoto"
URL = "https://cp.cloudflare.com/generate_204"
LOOPBACK = "127.0.0.1"
RUBY = """
doc = YAML.safe_load(STDIN.read, aliases: true)
keys = %w[proxies dns ipv6 global-client-fingerprint]
STDOUT.write(JSON.generate(doc.select { |key, value| keys.include?(key) }))
"""


def load_profile():
    with PROFILE.open("rb") as handle:
        data = subprocess.run(
            ["/usr/bin/ruby", "-ryaml", "-rjson", "-e", RUBY],
            stdin=handle, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=10, env={"PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"},
        )
    return json.loads(data.stdout)


def protocol(node):
    # Only fixed protocol tokens can reach the console, never arbitrary fields.
    kind = {"vless": "VLESS", "socks5": "SOCKS5",
            "hysteria2": "HY2", "hy2": "HY2"}[node["type"]]
    tags = [kind]
    if kind == "VLESS":
        transport = {"tcp": "TCP", "ws": "WS", "xhttp": "XHTTP"}[node.get("network", "tcp")]
        tags.append(transport)
        if transport == "XHTTP":
            tags.append("H3" if node.get("alpn") in (["h3"], "h3") else "H2")
            mode = node.get("xhttp-opts", {}).get("mode") or "auto"
            if mode not in ("auto", "packet-up", "stream-up", "stream-one"):
                raise ValueError()
            tags.append(mode)
        if node.get("flow") == "xtls-rprx-vision":
            tags.append("Vision")
        if node.get("encryption") not in (None, "", "none"):
            tags.append("VLESS-Encryption")
    if node.get("reality-opts") is not None:
        tags.append("REALITY")
    elif node.get("tls"):
        tags.append("TLS")
    if (node.get("ech-opts") or {}).get("enable"):
        tags.append("ECH")
    if kind == "HY2" and node.get("obfs"):
        tags.append("obfs")
    return "/".join(tags)


def chain_for(node, by_name):
    # Retain every named dialer, including the front required by a SOCKS5
    # exit. Missing/cyclic references must never fall back to a direct dial.
    chain = []
    seen = set()
    while True:
        name = node["name"]
        if name in seen:
            raise ValueError()
        seen.add(name)
        chain.append(node)
        front = node.get("dialer-proxy")
        if not front or front == "DIRECT":
            return list(reversed(chain))
        node = by_name[front]


def samples(profile):
    nodes = profile["proxies"]
    by_name = {item["name"]: item for item in nodes}
    if not nodes or len(nodes) != len(by_name):
        raise ValueError()
    cases = {"DIRECT": []}
    for node in nodes:
        chain = chain_for(node, by_name)
        label = " -> ".join(map(protocol, chain))
        cases.setdefault(label, chain)
    return cases


def configuration(profile, chain, port):
    # A separate DNS pool is needed for server names and ECH HTTPS records.
    # Omit policy/fallback rules that depend on the original groups or GeoIP.
    source = profile["dns"]
    bootstrap = source["proxy-server-nameserver"]
    if not bootstrap:
        raise ValueError()
    dns = {
        "enable": True, "enhanced-mode": "normal", "ipv6": source.get("ipv6", False),
        "proxy-server-nameserver": bootstrap,
        "nameserver": source.get("nameserver") or bootstrap,
        "direct-nameserver": source.get("direct-nameserver") or bootstrap,
        "default-nameserver": source.get("default-nameserver") or [],
    }
    nodes = []
    target = "DIRECT"
    for index, item in enumerate(chain):
        node = dict(item, name=f"hop-{index}")
        if index:
            node["dialer-proxy"] = target
        nodes.append(node)
        target = node["name"]
    config = {
        "mixed-port": port, "allow-lan": False, "bind-address": LOOPBACK,
        "mode": "rule", "ipv6": profile.get("ipv6", False), "log-level": "warning",
        "dns": dns, "proxies": nodes, "rules": [f"MATCH,{target}"],
    }
    if profile.get("global-client-fingerprint"):
        config["global-client-fingerprint"] = profile["global-client-fingerprint"]
    return config


def request(port, timeout, env):
    result = subprocess.run(
        ["/usr/bin/curl", "--disable", "--silent", "--proto", "=https",
         "--noproxy", "", "--socks5-hostname", f"{LOOPBACK}:{port}",
         "--max-time", str(timeout), "--output", os.devnull,
         "--write-out", "%{http_code}", URL],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=timeout + 3,
    )
    if result.returncode:
        return f"curl exit {result.returncode}"
    if result.stdout == b"204":
        return "HTTP 204"
    if len(result.stdout) == 3 and result.stdout.isdigit():
        return f"HTTP {int(result.stdout)}"
    return "invalid response"


def probe(binary, profile, chain, timeout, *, interface=None, diagnostic=None, timings=None, marks=None,
          no_probes=False, lead_ms=0):
    with tempfile.TemporaryDirectory(prefix="seoto-probe-") as root:
        config = Path(root) / "config.yaml"
        with socket.socket() as tcp:
            tcp.bind((LOOPBACK, 0))
            address = tcp.getsockname()
            cfg = configuration(profile, chain, address[1])
            if interface:
                cfg['interface-name'] = interface
            # JSON is also YAML. Quoting strings preserves credentials that
            # would otherwise look like numbers, dates or boolean values.
            fd = os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(cfg, handle, ensure_ascii=False)
        env = {"PATH": "/usr/bin:/bin", "HOME": root}
        command = [str(binary), "-f", str(config)]
        if diagnostic is not None:
            command.append('--verbose')
        if no_probes:
            command.append('--no-probes')
        launched = time.monotonic()
        child = subprocess.Popen(
            command, cwd=root, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE if diagnostic is not None else subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + timeout
            while child.poll() is None:
                if time.monotonic() >= deadline:
                    return "startup timeout"
                try:
                    with socket.create_connection(address, timeout=.25):
                        break
                except ConnectionRefusedError:
                    # A 50 ms poll gives a newly bound listener a substantial
                    # hidden warm-up period. Only instrumented cold starts
                    # need tight readiness bounds.
                    time.sleep(.002 if timings is not None else .05)
            else:
                return f"startup exit {child.returncode}"
            config.unlink()
            ready = time.monotonic()
            if lead_ms:
                time.sleep(lead_ms / 1000)
            started = time.monotonic() if lead_ms else ready
            status = request(address[1], timeout, env)
            if timings is not None:
                finished = time.monotonic()
                timings["ready_ms"] = round((ready - launched) * 1000)
                if lead_ms:
                    timings["lead_ms"] = round((started - ready) * 1000, 2)
                timings["request_ms"] = round((finished - started) * 1000)
                timings["launch_to_response_ms"] = round((finished - launched) * 1000)
                if marks is not None:
                    marks.update(launch=launched, request=started, finish=finished)
            return status
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            if diagnostic is not None:
                # Only keep a fixed label; never report arbitrary errors.
                allowed = set('ech-lookup connection-refused quic-timeout quic-handshake quic-peer-closed ech-handshake tls-certificate xhttp-stream http3-stream vless-setup io-timeout io-reset io-eof network-unreachable dns io-other protocol outbound timeout'.split())
                for line in child.stderr.read().decode(errors='replace').splitlines():
                    label = line.removeprefix('flow ended: ')
                    if label in allowed:
                        diagnostic.append(label)
                    elif timings is not None and line.startswith("seoto-stage "):
                        fields = line.split()
                        if (len(fields) == 3 and fields[1] in ("ech_ms","transport_ms")
                                and fields[2].isascii() and fields[2].isdigit() and len(fields[2]) <= 6):
                            timings[fields[1]] = int(fields[2])
                child.stderr.close()


def interrupt(*_):
    raise KeyboardInterrupt()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seoto", type=Path, default=BINARY)
    parser.add_argument("--timeout", type=int, default=20, help="seconds per startup and request")
    parser.add_argument("--case", type=int, nargs="+", help="only run these case numbers")
    parser.add_argument("--all", action="store_true", help="test each node in original order (no DIRECT control)")
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--interface", help="optional outbound interface-name for the private core")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt)
    if not 1 <= args.timeout <= 180:
        parser.error("timeout must be 1 to 180 seconds")
    if not args.seoto.is_file() or not os.access(args.seoto, os.X_OK):
        parser.error("missing executable, build the core or pass --seoto")
    try:
        profile = load_profile()
        if args.all:
            by_name = {n["name"]: n for n in profile["proxies"]}
            chains = [chain_for(n, by_name) for n in profile["proxies"]]
            cases = [(" -> ".join(map(protocol, chain)), chain) for chain in chains]
        else:
            cases = list(samples(profile).items())
    except Exception:
        print("Cannot read the active profile or identify its transport chains.", file=sys.stderr)
        return 2
    if args.case and not all(1 <= n <= len(cases) for n in args.case):
        parser.error(f"case number must be 1 to {len(cases)}")
    def check(item):
        number, (label, chain) = item
        try:
            status = probe(args.seoto.resolve(), profile, chain, args.timeout, interface=args.interface)
        except subprocess.TimeoutExpired:
            status = "request timeout"
        except OSError as exc:
            status = f"local error {exc.errno}"
        except Exception as exc:
            status = "local setup failed (" + type(exc).__name__ + ")"
        return number, label, status
    chosen = [item for item in enumerate(cases, 1) if not args.case or item[0] in args.case]
    failed = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        for number, label, status in executor.map(check, chosen):
            print(f"{number:2d}  {label}  {status}", flush=True)
            failed += status != "HTTP 204"
    print(f"{len(chosen) - failed}/{len(chosen)} returned HTTP 204")
    return int(failed != 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
