#!/usr/bin/env python3
"""Check GeoSite attribute intersection, inverse GeoIP, and live DNS reloading.

Both databases are synthetic. Only loopback sockets are opened, all domains
use .test and external downloads are disabled or directed to closed loopback.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import threading

from geodata_check import dat, dns, field
from mihomo_check import attempt, call, run, wait_for_forwarding
from smoke import LOCAL, WAIT, bound, exact, require, resolve


def sites(swapped=False):
    def entry(name, *attrs, kind=2):
        record = bytes([8, kind]) + field(18, name.encode())
        for attr in attrs:
            record += field(26, field(10, attr.encode()) + bytes([16, 0]))
        return field(18, record)
    cn = field(10, b'CN') + entry('cn.test')
    members = entry('in.test', 'red')
    active = entry('out.test', 'red', 'BLUE')
    if swapped:
        members, active = entry('out.test', 'red'), entry('in.test', 'RED', 'blue')
    shapes = (field(10, b'SHAPES') + entry('exact.test',kind=3) + entry('exact.test',kind=3)
              + entry('middle',kind=0) + entry(r'^item[0-9]+\.test$',kind=1))
    return field(10, cn) + field(10, field(10, b'GROUP') + members + active) + field(10, shapes)


def rejected(c, host):
    # The explicit DST-PORT rejection after GEOSITE makes both paths local.
    # Some controllers send SOCKS success before they choose a route.
    with socket.create_connection((LOCAL,c.mixed),timeout=WAIT) as client:
        client.sendall(bytes([5,1,0]))
        require(exact(client,2)==bytes([5,0]),'SOCKS negotiation failed')
        client.sendall(bytes([5,1,0,3,len(host)]) + host.encode() + bytes([0,1]) + b'test')
        try:
            while client.recv(64):
                pass
        except ConnectionResetError:
            pass


def exercise(binary, seoto, loader, matcher):
    with ExitStack() as scope:
        alternate = bound(scope, socket.SOCK_DGRAM)
        stop = threading.Event()
        origin = bound(scope)
        origin.settimeout(WAIT)
        readiness = bound(scope)

        def configure(c, primary):
            (c.root/'geoip.dat').write_bytes(dat([('192.0.2.0', 24)]))
            (c.root/'geosite.dat').write_bytes(sites())
            for server, backup in [(primary, False), (alternate, True)]:
                job = threading.Thread(target=dns, args=(server, stop, backup), daemon=True)
                job.start()
                scope.callback(job.join, 1)
            scope.callback(stop.set)
            c.config.write_text(json.dumps({
                'mode':'rule', 'ipv6':False, 'mixed-port':c.mixed,
                'allow-lan':False, 'tun':{'enable':False},
                'geodata-mode':True, 'geodata-loader':loader, 'geo-auto-update':False,
                'geosite-matcher':matcher,
                'geox-url':{k:f'http://{LOCAL}:1/closed' for k in ['geoip','geosite']},
                'dns':{'enable':True, 'listen':f'{LOCAL}:{c.dns}',
                    'ipv6':False, 'enhanced-mode':'redir-host', 'use-system-hosts':False,
                    'nameserver':[f'{LOCAL}:{c.upstream}'],
                    'nameserver-policy':{
                        'geosite:group@RED@blue':f'{LOCAL}:{alternate.getsockname()[1]}',
                        'geosite:shapes':f'{LOCAL}:{alternate.getsockname()[1]}',
                        'first.test,second.test':f'{LOCAL}:{alternate.getsockname()[1]}'}},
                'rules':[f'DST-PORT,{readiness.getsockname()[1]},DIRECT',
                         'GEOSITE,group@RED@blue,REJECT',
                         'DST-PORT,1,REJECT',
                         'GEOIP,!ZZ,DIRECT,no-resolve','MATCH,REJECT']
            }))

        with run(binary, seoto, configure) as c:
            def answer(host):
                return resolve(c.dns, host+'.test', False, expect_fake=False)
            def replace(data):
                pending = c.root/'next.dat'
                pending.write_bytes(data)
                pending.replace(c.root/'geosite.dat')
                return call(c,'/configs','PUT',{'path':str(c.config)})[0]

            wait_for_forwarding(c, readiness)
            settings = call(c,'/configs')[1]
            require(settings.get('mixed-port')==c.mixed, 'unexpected listener')
            rules = call(c,'/rules')[1]['rules']
            require(len(rules)==5 and rules[0]['extra']['hitCount']==1
                    and all(row['extra']['hitCount']==0 for row in rules[1:]),
                    'expected a clean GEOIP fixture')
            delivered = attempt(c,origin)
            rejected(c,'sub.out.test')
            rejected(c,'sub.in.test')
            hits = [row['extra']['hitCount'] for row in call(c,'/rules')[1]['rules'][1:]]
            require(delivered and hits==[1,1,1,0],
                    f'inverse GEOIP delivery={delivered}, hits={hits}')
            result = {'loader':settings.get('geodata-loader'), 'hits':hits,
                      'matcher':settings.get('geosite-matcher'),
                      'inverse_route':delivered,
                      'answers':[answer(h) for h in ('in','out','second','lan')],
                      'shapes':[answer(h) for h in ('exact','x.exact','has-middle','item42','item')]}
            if seoto:
                switch = 'succinct' if result['matcher']=='mph' else 'mph'
                require(call(c,'/configs','PATCH',{'geosite-matcher':switch})[0]==204
                        and call(c,'/configs')[1]['geosite-matcher']==switch,
                        'failed to switch matcher')
                require(answer('fresh.out')=='203.0.113.8' and answer('fresh.in')=='198.51.100.8',
                        'policy changed after switching matcher')
                require(replace(sites(True)) == 204, 'GeoSite reload failed')
                require([answer(h) for h in ('in','out')]==['203.0.113.8','198.51.100.9'],
                        'stale address after GeoSite policy change')
                require(replace(b'\x0a\x10') in (400,422), 'corrupt GeoSite reload accepted')
                require(answer('new.in')=='203.0.113.8', 'last working GeoSite index lost')
            return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seoto', type=Path, default=Path('target/compact/seoto'))
    parser.add_argument('--mihomo', type=Path, default=Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'))
    opts = parser.parse_args()
    rows = []
    for loader, matcher in [('standard','succinct'),('memconservative','succinct'),
                            ('memc','hybrid'),('standard','mph'),('memconservative','mph'),
                            ('memconservative','other')]:
        ref = exercise(opts.mihomo,False,loader,matcher)
        result = exercise(opts.seoto,True,loader,matcher)
        rows.append(dict(setting=loader, matcher=matcher, reference=ref, seoto=result,
                         seoto_switch=True,seoto_reload_rollback=True))
        require(ref==result, f'different outcomes for {loader}/{matcher}: {ref} / {result}')
        require(result['matcher']==('mph' if matcher in ('mph','hybrid') else 'succinct'),
                'unexpected matcher name')
        require(result['shapes']==['203.0.113.8','198.51.100.8','203.0.113.8',
                                  '203.0.113.8','198.51.100.8'], 'shape mismatch')
        require(result['inverse_route'] and result['answers']==[
            '192.0.2.9','203.0.113.8','203.0.113.8','10.1.2.3'], 'failed address checks')
    print(json.dumps(rows, indent=2))


if __name__=='__main__':
    main()
