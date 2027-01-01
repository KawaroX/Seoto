#!/usr/bin/env python3
"""Compare GEOIP routing and DNS fallback using only local sockets and synthetic data."""
from contextlib import ExitStack
from pathlib import Path
import argparse
import json
import socket
import struct
import threading

from mihomo_check import attempt, call, run, wait_for_forwarding
from smoke import LOCAL, bound, question, require, resolve


def field(tag, data):
    assert len(data)<128
    return bytes([tag,len(data)]) + data


def dat(include):
    series = field(10,b'ZZ')
    for network,bits in include:
        block = field(10,socket.inet_aton(network)) + bytes([16,bits])
        series += field(18,block)
    # The reference checks the CN entry before it loads any requested list.
    validate = field(10,b'CN') + field(18,field(10,socket.inet_aton('203.0.113.33'))+bytes([16,32]))
    return field(10,validate) + field(10,series)


def dns(sock, stop, backup):
    sock.settimeout(.1)
    while not stop.is_set():
        try:
            packet,peer = sock.recvfrom(4096)
        except socket.timeout:
            continue
        until = packet.find(b'\0',12)+5
        if until < 17 or until > len(packet):
            continue
        key = packet[12:until].lower()
        addr = {question('in.test'):'192.0.2.9',
                question('out.test'):'198.51.100.9',
                question('lan.test'):'10.1.2.3'}.get(key,'198.51.100.8')
        if backup:
            addr = '203.0.113.8'
        ipv4 = key[-4:]==b'\0\1\0\1'
        header = packet[:2]+struct.pack('!5H',0x8180,1,int(ipv4),0,0)
        record = struct.pack('!HHHIH',0xc00c,1,1,300,4)+socket.inet_aton(addr)
        sock.sendto(header + packet[12:until] + (record if ipv4 else b''),peer)


def check(binary, seoto):
    with ExitStack() as scope:
        backup = bound(scope,socket.SOCK_DGRAM)
        readiness = bound(scope)
        stop = threading.Event()
        def config(c, main):
            c.root.joinpath('geoip.dat').write_bytes(dat([(LOCAL,32),('192.0.2.0',24)]))
            for sock,alternate in [(main,False),(backup,True)]:
                # The inner controller context owns main and exits first.
                # Keep the worker's descriptor open until after join().
                reader = scope.enter_context(sock.dup())
                worker = threading.Thread(target=dns,args=(reader,stop,alternate),daemon=True)
                worker.start()
                scope.callback(worker.join,1)
            scope.callback(stop.set)
            c.config.write_text(json.dumps({
                'mixed-port':c.mixed,'allow-lan':False,'mode':'rule','tun':{'enable':False},
                'geodata-mode':True,'geo-auto-update':False,
                'geox-url':{'geoip':f'http://{LOCAL}:1/unavailable'},
                'dns':{'enable':True,'ipv6':False,'listen':f'{LOCAL}:{c.dns}',
                       'enhanced-mode':'redir-host','use-system-hosts':False,
                       'nameserver':[f'{LOCAL}:{c.upstream}'],
                       'fallback':[f'{LOCAL}:{backup.getsockname()[1]}'],
                       'fallback-filter':{'geoip':True,'geoip-code':'zz','ipcidr':[],'domain':[]}},
                'rules':[f'DST-PORT,{readiness.getsockname()[1]},DIRECT',
                         'GEOIP,ZZ,DIRECT,no-resolve','MATCH,REJECT']}))
        origin=bound(scope)
        origin.settimeout(.6)
        with run(binary,seoto,config) as c:
            wait_for_forwarding(c,readiness)
            def lookup(name):
                return resolve(c.dns,name,False,expect_fake=False)
            result = {'mode':call(c,'/configs')[1].get('geodata-mode'),
                      'route':attempt(c,origin),
                      'answers':[lookup(s+'.test') for s in ('in','out','lan')]}
            print('Seoto' if seoto else 'mihomo',result,flush=True)
            if seoto:
                def replace(data):
                    temp=c.root/'next.dat'
                    temp.write_bytes(data)
                    temp.replace(c.root/'geoip.dat')
                    return call(c,'/configs','PUT',{'path':str(c.config)})[0]
                require(replace(dat([('198.51.100.0',24)]))==204,'DAT reload failed')
                require(not attempt(c,origin),'old GEOIP ranges leaked across reload')
                require(lookup('in.test')=='203.0.113.8' and lookup('out.test')=='198.51.100.9',
                        'stale DNS country decision after replacing data')
                require(replace(b'\x0a\x10') in (400,422),'accepted corrupt database')
                require(not attempt(c,origin) and lookup('new.test')=='198.51.100.8',
                        'failed reload displaced active database')
                print('PASS atomic geoip.dat replacement, cache revalidation and rollback')
            return result


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--seoto',type=Path,default=Path('target/compact/seoto'))
    cli.add_argument('--mihomo',type=Path,default=Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'))
    opts=cli.parse_args()
    ref=check(opts.mihomo,False)
    result=check(opts.seoto,True)
    require(ref==result,'GEOIP routing or fallback differs from mihomo')
    require(result==dict(mode=True,route=True,answers=['192.0.2.9','203.0.113.8','10.1.2.3']),
            'unexpected synthetic GEOIP results')


if __name__=='__main__':
    main()
