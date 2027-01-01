#!/usr/bin/env python3
"""Check rule precedence and routed DNS with loopback-only synthetic traffic."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
from controller_check import Controller, exchange
from smoke import LOCAL, WAIT, bound, endpoint, exact, mock_dns, require, socks


def reserved_client(stack):
    client = stack.enter_context(socket.socket())
    client.settimeout(WAIT)
    client.bind((LOCAL, 0))
    return client


def domain(host, port):
    raw = host.encode("ascii")
    return bytes([3, len(raw)]) + raw + port.to_bytes(2, "big")


def configure(c, clients, origin):
    base = c.profile(c.mixed, "unused").split("proxy-providers:", 1)[0]
    base = base.replace("dns:\n", "dns:\n  respect-rules: true\n")
    client_ports = [client.getsockname()[1] for client in clients]
    port = origin.getsockname()[1]
    # The upstream has a local destination but no client source tuple.
    # Treating an unknown source as port zero or the upstream IP would reject
    # our own resolver. Only the INNER rule should match that DNS traffic.
    c.config.write_text(base + rf"""listeners:
  - name: named-socks
    type: socks
    listen: {LOCAL}
    port: {c.moved}
    users: [{{username: seoto, password: loopback-check}}]
rule-providers:
  clients:
    type: inline
    behavior: classical
    payload:
      - 'AND,((IP-CIDR,127.0.0.0/8),(DST-PORT,{client_ports[0]}),(SRC-PORT,{port}))'
rules:
  - 'AND,((IN-TYPE,INNER),(SRC-IP-CIDR,0.0.0.0/0)),REJECT'
  - 'AND,((IN-TYPE,INNER),(OR,((SRC-PORT,0-65535),(IN-PORT,0-65535)))),REJECT'
  - 'IN-TYPE,INNER,DIRECT'
  - 'RULE-SET,clients,DIRECT,src'
  - 'SRC-PORT,{client_ports[1]},DIRECT'
  - 'AND,((IN-TYPE,SOCKS5),(IN-NAME,DEFAULT-MIXED),(IN-PORT,{c.mixed}),(SRC-IP-CIDR,127.0.0.0/8),(DST-PORT,1-2/{port}),(DOMAIN-REGEX,^api[0-9]{{1,3}}\.seoto\.test$)),DIRECT'
  - 'DOMAIN-WILDCARD,*.seoto.test,DIRECT'
  - 'AND,((IN-NAME,named-socks),(IN-PORT,{c.moved}),(IN-USER,seoto)),DIRECT'
  - 'MATCH,REJECT'
""")


def check(c, client, origin, target, expected, password=None, payload=None):
    client.connect((LOCAL, c.moved if password else c.mixed))
    socks(client, 1, target, password)
    with origin.accept()[0] as remote:
        remote.settimeout(WAIT)
        exchange((client, remote))
        port = str(client.getsockname()[1])
        rows = [row for row in c.api("/connections")["connections"]
                if str(row["metadata"]["sourcePort"]) == port]
        require(len(rows) == 1 and rows[0]["rule"] == expected, "wrong matched rule")
        if payload is not None:
            require(rows[0]["rulePayload"] == payload, "wrong matched rule payload")
    client.close()


def rejected_domain(c, client, host, port, queried):
    count = len(queried)
    client.connect((LOCAL, c.mixed))
    client.sendall(b"\x05\x01\x00")
    require(exact(client, 2) == b"\x05\x00", "bad SOCKS greeting")
    client.sendall(b"\x05\x01\x00" + domain(host, port))
    response = exact(client, 2)
    require(response[0] == 5 and response[1] != 0, "blocked destination allowed")
    require(len(queried) == count, "rejected destination triggered DNS")
    client.close()


def sub_rules(c, stack, origin, queried):
    base = c.profile(c.mixed, "unused").split("proxy-providers:", 1)[0]
    base = base.replace("dns:\n", "dns:\n  respect-rules: true\n")
    profile = base + """sub-rules:
  skipped:
    - IP-CIDR,127.0.0.0/8,DIRECT
  outer:
    - DOMAIN,first.sub.test,REJECT
    - SUB-RULE,(NETWORK,TCP),inner
    - DOMAIN,outer.sub.test,DIRECT
  inner:
    - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
    - 'AND,((DOMAIN,inner.sub.test),(IP-CIDR,127.0.0.0/8)),DIRECT'
rules:
  - IN-TYPE,INNER,DIRECT
  - DOMAIN,first.sub.test,DIRECT
  - SUB-RULE,(NETWORK,UDP),skipped
  - SUB-RULE,(DOMAIN-SUFFIX,sub.test),outer
  - DOMAIN,fallback.sub.test,DIRECT
  - MATCH,REJECT
"""
    c.api("/configs", "PUT", {"payload": profile}, 204)
    rows = c.api("/rules")["rules"]
    guard = "(DOMAIN-SUFFIX,sub.test)"
    require(len(rows) == 6 and rows[3]["type"] == "SubRules"
            and rows[3]["proxy"] == "outer" and rows[3]["payload"] == guard,
            "SUB-RULE missing from ordered rule metadata")
    port = origin.getsockname()[1]
    rejected_domain(c, reserved_client(stack), "blocked.sub.test", port, queried)
    for host, kind, payload in [
        ("first.sub.test", "Domain", "first.sub.test"),
        ("inner.sub.test", "SubRules", guard),
        ("outer.sub.test", "SubRules", guard),
        ("fallback.sub.test", "Domain", "fallback.sub.test"),
    ]:
        check(c, reserved_client(stack), origin, domain(host, port), kind, payload=payload)
    for bad in ("SUB-RULE,missing", "SUB-RULE,(NETWORK,TCP),outer"):
        broken = profile.replace("IP-CIDR,127.0.0.0/8,REJECT,no-resolve", bad)
        c.api("/configs", "PUT", {"payload": broken}, 400)
    check(c, reserved_client(stack), origin, domain("outer.sub.test", port),
          "SubRules", payload=guard)
    print("PASS nested SUB-RULE order, fallthrough, lazy DNS and invalid graph rollback")
    prior = c.api("/rules")["rules"][3]["extra"]
    require(prior["hitCount"] >= 3 and prior["hitAt"] != "1970-01-01T00:00:00Z",
            "missing SUB-RULE hit count")
    c.api("/rules/disable", "PATCH", {"3": True}, 401, auth=False)
    c.api("/rules/disable", "PATCH", {"3": True, "bad": True}, 400)
    require(not c.api("/rules")["rules"][3]["extra"]["disabled"], "partial invalid edit")
    c.api("/rules/disable", "PATCH", {"3": True, "-1": True, "99999": True}, 204, unix=True)
    disabled = c.api("/rules")["rules"][3]
    require(disabled["extra"]["disabled"] and disabled["proxy"] == "outer"
            and disabled["extra"]["hitCount"] == prior["hitCount"], "lost switch metadata")
    rejected_domain(c, reserved_client(stack), "outer.sub.test", port, queried)
    moved = profile.replace("  - IN-TYPE,INNER,DIRECT", "  - DOMAIN,extra.test,REJECT\n  - IN-TYPE,INNER,DIRECT")
    c.api("/configs", "PUT", {"payload": moved}, 204)
    rows = c.api("/rules")["rules"]
    require(rows[4]["extra"]["disabled"] and rows[4]["extra"]["hitCount"] == prior["hitCount"]
            and not rows[3]["extra"]["disabled"], "switch did not follow the rule")
    c.api("/rules/disable", "PATCH", {"4": None}, 204)
    check(c, reserved_client(stack), origin, domain("outer.sub.test", port),
          "SubRules", payload=guard)
    print("PASS rule counters, authenticated switches, atomic failure and reordering")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seoto", type=Path, default=Path("target/release/seoto"))
    binary = parser.parse_args().seoto.resolve(strict=True)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))).resolve()
        origin = bound(stack)
        upstream = bound(stack, socket.SOCK_DGRAM)
        clients = [reserved_client(stack) for _ in range(6)]
        c = Controller(root, upstream)
        configure(c, clients, origin)
        ended = threading.Event()
        queried = []
        worker = threading.Thread(target=mock_dns, args=(upstream, ended, queried), daemon=True)
        worker.start()
        stack.callback(worker.join, WAIT)
        stack.callback(ended.set)
        port = origin.getsockname()[1]
        with c.launch(binary):
            rows = c.api("/rules")["rules"]
            require(rows[3]["type"] == "RuleSet" and rows[3]["size"] == 1, "provider omitted")
            require(rows[4]["type"] == "SrcPort" and "{1,3}" in rows[5]["payload"],
                    "lost port or regex metadata")
            check(c, clients[0], origin, endpoint(LOCAL, port), "RuleSet")
            check(c, clients[1], origin, endpoint(LOCAL, port), "SrcPort")
            check(c, clients[5], origin, endpoint(LOCAL, port), "AND", "loopback-check")
            require(not queried, "matching client metadata triggered DNS")
            check(c, clients[2], origin, domain("api12.seoto.test", port), "AND")
            check(c, clients[3], origin, domain("www.seoto.test", port), "DomainWildcard")
            require(queried, "no DNS query reached the test upstream")
            check(c, clients[4], origin, domain("deep.sub.seoto.test",port), "DomainWildcard")
            rejected_domain(c, reserved_client(stack), "seoto.test", port, queried)
            sub_rules(c, stack, origin, queried)
    print("PASS source rules, swapped provider tuples, inbound metadata, regex, wildcard and routed DNS")


if __name__ == "__main__":
    main()
