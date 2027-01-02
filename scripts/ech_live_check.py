#!/usr/bin/env python3
"""Check continued HTTPS delivery after a simulated ECH failure in the Rust test build.

Pipe one temporary node directly to the ignored test. Never log a node, URL,
credential, raw error or test stdout. No live controller or system setting is used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

import probe


TEST = 'outbound::ech::tests::live_h3_continues_through_ech_outage_until_reset'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test-binary', type=Path, required=True)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--case', type=int, nargs='+', required=True)
    args = parser.parse_args()
    binary = args.test_binary.resolve(strict=True)
    directory = Path(__file__).resolve().parents[1] / 'target'
    if directory.resolve() not in binary.parents or not binary.name.startswith('seoto-'):
        parser.error('expected a local Seoto test executable')
    profile = probe.load_profile()
    rows = []
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    for n in args.case:
        if not 1 <= n <= len(profile['proxies']):
            parser.error('unavailable case')
        node = profile['proxies'][n - 1]
        protocol = probe.protocol(node)
        if ('XHTTP/H3' not in protocol or '/ECH' not in protocol
                or node.get('dialer-proxy') not in (None, '', 'DIRECT')
                or node.get('skip-cert-verify')):
            parser.error('requires verified direct ECH and H3')
        config = probe.configuration(profile, [node], 0)
        config['interface-name'] = args.interface
        try:
            result = subprocess.run(
                [str(binary), '--ignored', '--exact', TEST, '--test-threads=1'],
                capture_output=True, timeout=50, input=json.dumps(config).encode(),
                env={'PATH': '/usr/bin:/bin'},
            )
            ok = result.returncode == 0 and b'test result: ok. 1 passed' in result.stdout
            diagnostic = next((s for s in ('user dial', 'verified destination TLS',
                                           'private profile', 'direct H3 node', 'bootstrap')
                               if s.encode() in result.stdout), 'test assertion')
        except subprocess.TimeoutExpired:
            ok, diagnostic = False, 'deadline'
        row = dict(case=n, protocol=protocol, passed=ok)
        if ok:
            row.update(initial_204=1, outage_204=3, internal_probe_blocked=True,
                       post_reset_dial_blocked=True)
        else:
            row['failure'] = diagnostic
        rows.append(row)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise SystemExit('test executable changed during run')
    print(json.dumps(dict(test_sha256=digest, tun=False, runs=rows), indent=2))
    if not all(row['passed'] for row in rows):
        raise SystemExit('one or more live tests failed')


if __name__ == '__main__':
    main()
