#!/usr/bin/env python3
"""Verify rule-routed DNS and explicit overrides against a local trap."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import tempfile
import threading
from controller_check import Controller
from smoke import LOCAL, bound, check_tcp, mock_dns, question, require, resolve


def run(binary):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp')))
        upstream = bound(stack, socket.SOCK_DGRAM)
        c = Controller(root,upstream)
        server = f'{LOCAL}:{c.upstream}'
        cfg = {'mixed-port':c.mixed, 'external-controller':f'{LOCAL}:{c.port}',
               'external-controller-unix':str(c.unix),'secret':c.secret,
               'dns':{'enable':True,'respect-rules':True,'enhanced-mode':'redir-host',
                      'nameserver':[server],'default-nameserver':[server],
                      'proxy-server-nameserver':[server],'use-system-hosts':False,
                      'nameserver-policy':{'tagged.seoto.test':server+'#DIRECT'}},
               'rules':[f'DST-PORT,{c.upstream},REJECT','MATCH,DIRECT']}
        c.config.write_text(json.dumps(cfg))
        seen, stop = [],threading.Event()
        thread = threading.Thread(target=mock_dns,args=(upstream,stop,seen),daemon=True)
        thread.start()
        stack.callback(thread.join,1)
        stack.callback(stop.set)
        stack.enter_context(c.launch(binary))
        def query(name):
            return c.api('/dns/query?name='+name,status=(200,502),unix=True)
        require(not (query('blocked.seoto.test') or {}).get('Answer'), 'REJECT answered')
        require(not seen,'rejected nameserver leaked a direct query')
        print('PASS rule-routed upstream rejects without reaching the DNS trap')
        require(query('tagged.seoto.test')['Answer'][0]['data']==LOCAL,'explicit DNS tag ignored')
        require(question('tagged.seoto.test') in seen,'tagged name not received')
        print('PASS explicit DNS group overrides rules')
        cfg['rules']=[f'IP-CIDR,{LOCAL}/32,DIRECT,no-resolve','MATCH,REJECT']
        cfg['dns']['nameserver']=[f'resolver.seoto.test:{c.upstream}']
        def reload(expected=204):
            c.api('/configs?force=true','PUT',{'payload':json.dumps(cfg)},expected,unix=True)
        reload()
        require(query('routed.seoto.test')['Answer'][0]['data']==LOCAL,'named upstream did not resolve')
        require(question('resolver.seoto.test') in seen and question('routed.seoto.test') in seen,
                'bootstrap or query did not reach local server')
        print('PASS independent DNS bootstrap and IP-CIDR routing after reload')
        cfg['hosts']={'+.pin.test':'192.0.2.3','exact.pin.test':['192.0.2.8','192.0.2.9'],
                      'alias.pin.test':'exact.pin.test'}
        reload()
        def addresses(name):
            return sorted(row['data'] for row in query(name)['Answer'])
        require(addresses('alias.pin.test')==['192.0.2.8','192.0.2.9'],'alias or addresses lost')
        require(addresses('sub.other.pin.test')==['192.0.2.3'],'wildcard ignored')
        require(all(question(name) not in seen for name in
                    ('alias.pin.test','exact.pin.test','sub.other.pin.test')), 'static host leaked')
        cfg['hosts']['exact.pin.test']='alias.pin.test'
        reload((400,422))
        require(addresses('alias.pin.test')==['192.0.2.8','192.0.2.9'],'cycle damaged active resolver')
        del cfg['hosts']
        def patch(fields):
            c.api('/configs','PATCH',fields,204,unix=True)
        patch({'dns':{'use-hosts':False}})
        require(addresses('fresh.pin.test')==[LOCAL],'use-hosts false ignored')
        patch({'dns':{'use-hosts':True}})
        require(addresses('fresh.pin.test')==['192.0.2.3'],'upstream cache shadowed hosts')
        patch({'hosts':{'fresh.pin.test':'192.0.2.4'}})
        require(addresses('fresh.pin.test')==['192.0.2.4'],'hosts patch did not take effect')
        patch({'hosts':{}})
        require(addresses('fresh.pin.test')==[LOCAL],'removing override retained old address')
        print('PASS hosts overrides, aliases, wildcard, cycle rollback, disable and cache invalidation')
        cfg['dns']['proxy-server-nameserver']=[]
        reload((400,422))
        require(query('retained.seoto.test')['Answer'][0]['data']==LOCAL,'rejected config displaced working resolver')
        c.api('/configs','PATCH',{'interface-name':'invalid-if-231'},(400,422),unix=True)
        require(c.api('/configs',unix=True)['interface-name']=='','invalid binding committed')
        print('PASS reject incomplete bootstrap and bad interface without disturbing DNS')
        origin = bound(stack)
        cfg['rules'] = ['MATCH,DIRECT']
        cfg['dns'].update({'listen':f'{LOCAL}:{c.dns}', 'nameserver':[server],
                           'proxy-server-nameserver':[server], 'direct-nameserver':[server],
                           'enhanced-mode':'fake-ip', 'fake-ip-range':'198.18.0.1/16'})
        cfg['hosts'] = {'+.static.test':LOCAL}
        reload()
        for tcp in (False, True):
            require(resolve(c.dns, 'wire.static.test', tcp, expect_fake=False)==LOCAL,
                    'static host shadowed by fake IP')
        check_tcp(c.mixed, origin, 'tunnel.static.test', True)
        require(all(question(name) not in seen for name in
                    ('wire.static.test','tunnel.static.test')), 'DNS or CONNECT sent static host upstream')
        print('PASS TCP/UDP DNS and DIRECT CONNECT respect static hosts in fake-IP mode')


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--seoto', type=Path, default=Path("target/compact/seoto"))
    run(cli.parse_args().seoto.resolve(strict=True))
