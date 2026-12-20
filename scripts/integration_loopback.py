#!/usr/bin/env python3
"""Exercise generated Argus SOCKS5 configs through a local Xray VLESS server."""

from __future__ import annotations

import argparse
import http.server
import json
import os
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

UUID = "11111111-1111-4111-8111-111111111111"
def free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Xray exited early with status {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Xray did not listen on 127.0.0.1:{port}")


def stop(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


class IPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data = self.server.identity.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        if query[12:] != b'\x07example\x03com\0\0\1\0\1':
            return
        self.server.hits += 1
        reply = query[:2] + bytes.fromhex('81800001000100000000') + query[12:]
        sock.sendto(reply + bytes.fromhex('c00c000100010000003c0004c0000201'), self.client_address)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--argus', required=True)
    parser.add_argument('--xray', required=True)
    parser.add_argument('--legacy-argus', help='optional 369f4d1 binary for upgrade test')
    args = parser.parse_args()
    binary = str(Path(args.argus).resolve())
    current = binary
    if args.legacy_argus:
        binary = str(Path(args.legacy_argus).resolve())
    xray = str(Path(args.xray).resolve())
    host = '127.0.0.1'
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert, key = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-keyout',key,'-out',cert,'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],
                       check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)

        def serve(server):
            stack.enter_context(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            return server.server_address[1]

        dns = socketserver.UDPServer((host,0),DNS)
        dns.hits = 0
        dns_port = serve(dns)
        links = []
        for i in (1,2):
            https = http.server.ThreadingHTTPServer((host,0),IPHandler)
            https.identity = f'192.0.2.{i}'
            https.socket = tls.wrap_socket(https.socket,server_side=True)
            destination = serve(https)
            port = free_port(socket.SOCK_STREAM)
            # Both upstreams accept the same target, each routes to a different TLS fixture.
            def target(tag, number):
                return {'protocol':'freedom','tag':tag,'settings':{
                    'redirect':f'{host}:{number}', 'finalRules':[
                        {'action':'allow','ip':[host],'port':number},{'action':'block'}]}}
            config = {'inbounds':[{'listen':host,'port':port,'protocol':'vless',
                'settings':{'clients':[{'id':UUID}],'decryption':'none'}}],
                'outbounds':[target('web',destination),target('dns',dns_port)],
                'routing':{'rules':[{'type':'field','network':'udp','outboundTag':'dns'},
                                    {'type':'field','network':'tcp','outboundTag':'web'}]}}
            path = root / f'{i}.json'
            path.write_text(json.dumps(config))
            proc = subprocess.Popen([xray,'run','-config',path],env={},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            stack.callback(stop,proc)
            wait_port(port,proc)
            links.append(f'vless://{UUID}@{host}:{port}?encryption=none#A{i}')
        dead = stack.enter_context(socket.socket())
        dead.bind((host,0))
        links.append(f'vless://{UUID}@{host}:{dead.getsockname()[1]}?encryption=none#Dead')
        source = root / 'links'
        source.write_text('\n'.join(links))
        env = dict(ARGUS_XRAY=xray, ARGUS_WORKDIR=str(root/'state'), ARGUS_CHECK_CA=str(cert),
                   ARGUS_CHECK_URL='https://localhost:443/', ARGUS_CHECK_DNS=f'{host}:{dns_port}')

        def cli(*args, fail=False):
            result = subprocess.run([binary,*args],env=env,capture_output=True,text=True,timeout=55)
            if bool(result.returncode) != fail:
                raise RuntimeError(f'{args[0]} unexpected exit {result.returncode}: {result.stderr[:240]}')
            return result.stdout

        cli('subscription','import','--file',source)
        a,b,bad = [line.split()[0] for line in cli('nodes','list').splitlines()]
        socks = str(free_port(socket.SOCK_STREAM))
        stack.callback(cli,'stop')

        def apply(node, fail=False):
            return cli('apply','--node',node,'--port',socks,'--udp-address','127.0.0.2',fail=fail)

        def status():
            return dict(line.split('=',1) for line in cli('status').splitlines())

        def verify(node, n):
            s = status()
            assert s['state']=='running' and s['port']==socks and s['node']==node
            before = dns.hits
            answer = cli('test')
            assert f'ip=192.0.2.{n} ' in answer and 'udp=ok' in answer and dns.hits>before
            assert 'relay=127.0.0.2:' in answer and 'relay_status=ok' in answer
            print(f'port={socks}',answer.strip())
            return s['pid']

        apply(bad,fail=True)
        assert status()['state']=='stopped'
        apply(a)
        pid = verify(a,1)
        apply(a)
        assert status()['pid']==pid
        apply(b)
        pid_b = verify(b,2)
        if args.legacy_argus:
            state = root / 'state'
            legacy = {key: (state / key).read_bytes() for key in ('catalog.json', 'runtime.json')}
            binary = current
            assert verify(b,2) == pid_b
            for key, contents in legacy.items():
                assert (state / 'backup' / key).read_bytes() == contents == (state / key).read_bytes()
            print('PASS: upgrade preserves running PID, catalog and exact v0 backups')
        cli('rollback')
        verify(a,1)
        apply(bad,fail=True)
        verify(a,1)
        cli('restart')
        cli('stop')
        assert status()['state']=='stopped'
        cli('start')
        verify(a,1)
        # Two listeners, two distinct upstreams, one managed process.
        apply(a)
        second = str(free_port(socket.SOCK_STREAM))
        previous = status()['pid']
        cli('select','--name','second','--node',b,'--port',second)
        assert status()['pid']==previous
        cli('apply')
        shared = status()['pid']
        assert shared != previous
        def both():
            before = dns.hits
            out = cli('test')
            assert out.count('udp=ok')==2 and dns.hits>=before+2
            assert 'ip=192.0.2.1 ' in out and 'ip=192.0.2.2 ' in out
            assert 'relay=127.0.0.1:' in out and 'relay=127.0.0.2:' in out
            print('shared',status()['pid'],out.strip())
        both()
        cli('apply')
        assert status()['pid']==shared
        cli('apply','--name','second','--node',bad,'--port',second,fail=True)
        both()
        cli('rollback')
        verify(a,1)
        print('PASS: two listeners, one process, rejected second route restores both')
        print('PASS: first failure, no-op PID, A/B switch, rollback, automatic restore, restart, stop/start')


if __name__ == '__main__':
    main()
