#!/usr/bin/env python3
"""Compare real/fake answers, provider reloads and GeoSite fallback on loopback.

Only documentation addresses are returned by the two test DNS servers.
The two local upstream logs also reveal unwanted lookups of synthesized names.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import struct
import threading

from geosite_check import sites
from controller_check import eventually
from mihomo_check import call, run, wait_for_forwarding
from smoke import LOCAL, bound, question, require, resolve


def respond(sock, stop, seen, address, delay=0):
    sock.settimeout(.1)
    while not stop.is_set():
        try:
            packet, peer = sock.recvfrom(4096)
        except socket.timeout:
            continue
        end = packet.find(b'\0',12) + 5
        if not 17 <= end <= len(packet):
            continue
        name = packet[12:end]
        seen.add(name.lower())
        is_a = name.endswith(bytes([0,1,0,1]))
        header = packet[:2]+struct.pack('!5H',0x8180,1,int(is_a),0,0)
        payload = struct.pack('!HHHIH',0xc00c,1,1,300,4)+socket.inet_aton(address)
        if delay and stop.wait(delay):
            return
        sock.sendto(header+name+(payload if is_a else b''),peer)


def check(binary, seoto, mode):
    with ExitStack() as scope:
        ready = bound(scope)
        secondary = bound(scope,socket.SOCK_DGRAM)
        stop = threading.Event()
        seen = [set(),set()]
        ips = ['192.0.2.9','203.0.113.8']
        workers = ExitStack()
        scope.callback(workers.close)
        def configure(c, primary):
            for i,server in enumerate([primary,secondary]):
                # A loopback main reply can arrive before the reference
                # schedules its second socket. Hold only default-mode primary
                # replies to make concurrent requests externally observable.
                delay = .02 if i==0 and mode=='fallback' else 0
                t = threading.Thread(target=respond,args=(server,stop,seen[i],ips[i],delay),daemon=True)
                t.start()
                workers.callback(t.join,1)
            workers.callback(stop.set)
            (c.root/'geosite.dat').write_bytes(sites())
            provider = c.root/'group.yaml'
            provider.write_text('payload:\n  - "+.provider.test"\n')
            backup = f'{LOCAL}:{secondary.getsockname()[1]}'
            dns = {'enable':True, 'listen':f'{LOCAL}:{c.dns}',
                   'ipv6':False, 'use-system-hosts':False,'enhanced-mode':'fake-ip',
                   'fake-ip-range':'198.18.0.1/16','nameserver':[f'{LOCAL}:{c.upstream}']}
            if mode=='fallback':
                dns.update({'enhanced-mode':'redir-host','fallback':[backup],
                            'fallback-filter':{'geoip':False,'geosite':['group@red@blue'],
                                               'domain':['+.always.test'],'ipcidr':[]}})
            elif mode=='policy':
                dns.update({'enhanced-mode':'redir-host','nameserver-policy':{
                    'rule-set:remote,other':[backup]}})
            elif mode=='rule':
                dns.update({'fake-ip-filter-mode':'rule','fake-ip-filter':[
                    'DOMAIN,pin.out.test,fake-ip','GEOSITE,group@red@blue,real-ip',
                    'DOMAIN-KEYWORD,keep,fake-ip','RULE-SET,remote,real-ip',
                    'RULE-SET,other,real-ip','DOMAIN-SUFFIX,always.test,real-ip',
                    'DOMAIN-REGEX,^item[0-9]+[.]test$,real-ip',
                    'DOMAIN-WILDCARD,*.wild.test,real-ip',
                    'DOMAIN-WILDCARD,q?.sample.test,real-ip',
                    'DOMAIN-WILDCARD,x*z.sample.test,real-ip','MATCH,fake-ip']})
            else:
                dns.update({'fake-ip-filter-mode':mode,
                            'fake-ip-filter':['geosite:group@red@blue','rule-set:remote,other','+.always.test']})
            cfg={'mode':'rule','mixed-port':c.mixed,'ipv6':False,'allow-lan':False,
                 'tun':{'enable':False},'geo-auto-update':False,'dns':dns,
                 'geox-url':{'geosite':f'http://{LOCAL}:1/closed'},
                 'rule-providers':{
                     'remote':{'type':'file','behavior':'domain','path':'./group.yaml'},
                     'other':{'type':'inline','behavior':'classical',
                              'payload':['IP-CIDR,192.0.2.0/24,no-resolve','DOMAIN,extra.test']}},
                 'rules':[f'DST-PORT,{ready.getsockname()[1]},DIRECT','MATCH,REJECT']}
            c.config.write_text(json.dumps(cfg))

        with run(binary,seoto,configure) as c, workers:
            wait_for_forwarding(c,ready)
            providers=call(c,'/providers/rules')[1]['providers']
            require(providers['remote']['ruleCount']==1 and providers['other']['ruleCount']==2,
                    f'provider count {providers["remote"]["ruleCount"]} / {providers["other"]["ruleCount"]}')
            def query(host,tcp=False):
                ip=resolve(c.dns,host,tcp,expect_fake=False)
                if ip.startswith('198.18.'):
                    return 'fake'
                require(ip in ips, 'unexpected answer')
                return 'main' if ip==ips[0] else 'alternate'
            def reload():
                return call(c,'/configs?force=true','PUT',{'path':str(c.config)})[0]
            names=['in.test','out.test','pin.out.test','a.provider.test','keep.provider.test',
                   'extra.test','a.always.test','item5.test','a.wild.test','a.b.wild.test','plain.test',
                   'q1.sample.test','q12.sample.test','xz.sample.test']
            answers=[query(name,i%2==1) for i,name in enumerate(names)]
            if mode=='fallback':
                # A usable primary can beat the thread logging the backup.
                eventually(lambda: all(question(name) in seen[1] for name in names),
                           'parallel fallback did not reach all expected upstreams')
            contacted=[[i for i,name in enumerate(names) if question(name) in pool] for pool in seen]
            require(all(question(name) not in seen[0]|seen[1] for name,hit in zip(names,answers)
                        if hit=='fake'),'synthesized name leaked upstream')
            if seoto and mode=='rule':
                for invalid in ('IP-CIDR,192.0.2.0/24,real-ip','MATCH,DIRECT','RULE-SET,absent,real-ip'):
                    status,_=call(c,'/configs','PATCH',{'dns':{'fake-ip-filter':[invalid]}})
                    require(status in (400,422),'invalid fake IP rule accepted')
                    require(query('a.b.wild.test')=='main' and query('pin.out.test')=='fake',
                            'rejected update displaced rules')
            if seoto and mode in ('policy','fallback'):
                if mode=='policy':
                    require(query('switched.test')=='main','incorrect initial selection')
                    path=c.root/'group.yaml'
                    path.write_text('payload:\n  - "switched.test"\n')
                else:
                    path=c.root/'geosite.dat'
                    temp=c.root/'next.dat'
                    temp.write_bytes(sites(swapped=True))
                    temp.replace(path)
                require(reload()==204,'DNS policy reload failed')
                pair=['a.provider.test','switched.test'] if mode=='policy' else ['out.test','in.test']
                require([query(h) for h in pair]==['main','alternate'],'stale cached selection')
                temp=c.root/'bad.data'
                temp.write_bytes(b'\x0a\x30' if mode=='fallback' else b'payload: []')
                temp.replace(path)
                require(reload() in (400,422),'bad policy data accepted')
                require([query(h) for h in pair]==['main','alternate'],'bad reload displaced policy')
            return {'answers':answers,'upstream_indices':contacted}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--seoto',type=Path,required=True)
    p.add_argument('--mihomo',type=Path,default=Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'))
    args=p.parse_args()
    results={}
    for mode in ('blacklist','whitelist','rule','policy','fallback'):
        ref=check(args.mihomo,False,mode)
        actual=check(args.seoto,True,mode)
        require(ref['answers']==actual['answers'],f'{mode} answers differ {ref} / {actual}')
        expected=[[i for i,hit in enumerate(ref['answers']) if hit==label]
                  for label in ('main','alternate')]
        if mode=='fallback':
            expected[1]=list(range(len(ref['answers'])))
        require(actual['upstream_indices']==expected,f'{mode} unexpected upstream {actual}')
        require(ref['upstream_indices']==expected,f'{mode} reference routing differs {ref}')
        results[mode]={'reference':ref,'seoto':actual}
    print(json.dumps(results,indent=2))


if __name__=='__main__':
    main()
