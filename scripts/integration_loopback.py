#!/usr/bin/env python3
"""Exercise generated Argus SOCKS5 configs through a local Xray VLESS server."""

from __future__ import annotations

import argparse
import http.client
import http.server
import secrets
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
        if getattr(self.server, 'pause', False):
            self.server.paused.set()
            self.server.resume.wait(10)
            self.close_connection = True
            return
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
    parser.add_argument('--services', action='store_true')
    args = parser.parse_args()
    if args.services and args.legacy_argus:
        parser.error('test migration and supervised mode separately')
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

        state = root / 'state'
        def service(*argv):
            sock = state / ('argus.sock' if argv[0]=='daemon' else 'runtime/xray.sock')
            old = sock.stat().st_ctime_ns if sock.exists() else None
            proc = subprocess.Popen([binary,*argv],env=env,stdout=subprocess.DEVNULL)
            stack.callback(stop,proc)
            for _ in range(250):
                assert proc.poll() is None, argv
                if sock.is_socket() and sock.stat().st_ctime_ns!=old:
                    return proc
                time.sleep(.02)
            raise RuntimeError('service socket not ready')

        if args.services:
            cli('service-init')
            ui_host = f'127.0.0.1:{free_port(socket.SOCK_STREAM)}'
            cli('web-listen', ui_host)
            password = secrets.token_hex(18)
            subprocess.run([binary, 'web-password'], input=password.encode(), env=env, check=True)
            core = service('xray-service')
            manager = service('daemon','--supervised')
            cli('--offline','status',fail=True)
        cli('subscription','import','--file',source)
        a,b,bad = [line.split()[0] for line in cli('nodes','list').splitlines()]
        socks = str(free_port(socket.SOCK_STREAM))
        if not args.services:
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
        if args.services:
            if int(Path(f'/proc/{pid}/stat').read_text().split()[3])!=core.pid:
                cli('stop')
                raise AssertionError('managed Xray not owned by xray-service')
            stop(manager)
            cli('status',fail=True)
            assert 'udp=ok' in cli('--offline','test')
            manager = service('daemon','--supervised')
            assert verify(a,1)==pid
            print('PASS: manager down, active traffic and child PID preserved')
            # Hold B during actual HTTPS verification; SIGKILL must not leave
            # B serving, even if nobody starts the manager again.
            https.paused, https.resume = threading.Event(), threading.Event()
            https.pause = True
            with subprocess.Popen([binary,'apply','--node',b,'--port',socks,
                                   '--udp-address','127.0.0.2'],env=env,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as switch:
                try:
                    assert https.paused.wait(8)
                    manager.kill()
                    manager.wait(timeout=3)
                    assert switch.wait(timeout=5) != 0
                finally:
                    https.pause = False
                    https.resume.set()
                    stop(switch)
            wait_port(int(socks),core)
            # A stale manager socket must not trigger standalone fallback.
            cli('status',fail=True)
            assert '192.0.2.1' in cli('--offline','test')
            manager = service('daemon','--supervised')
            pid = verify(a,1)
            print('PASS: manager SIGKILL during B restores A before manager restart')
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
        if args.services:
            headers = {'Origin': 'http://'+ui_host, 'Content-Type': 'application/json'}
            def api(method, path, body=None, code=200):
                conn = http.client.HTTPConnection(ui_host, timeout=15)
                conn.request(method, '/api/v1/'+path, json.dumps(body) if body else None, headers)
                response = conn.getresponse()
                data = json.loads(response.read())
                conn.close()
                assert response.status == code, (path, response.status)
                if path == 'login':
                    headers['Cookie'] = response.getheader('Set-Cookie').split(';')[0]
                return data
            api('POST', 'login', {'password': password})
            def settings():
                view = api('GET','status')
                headers['X-CSRF-Token'] = view['csrf']
                return view, {k:view[k] for k in ('revision','generation')}
            view, guard = settings()
            route = view['desired'][0]
            path = 'routes/' + route['name']
            api('DELETE', path, guard, 409)
            api('POST', 'runtime/stop', guard)
            view, guard = settings()
            assert view['state']=='stopped'
            api('DELETE', path, guard)
            view, guard = settings()
            assert not view['desired'] and len(view['confirmed'])==1
            api('PUT', path, guard | route)
            assert settings()[0]['desired']==[route]
            print('PASS: saved panel address, live delete denied, stopped delete and recreate')
        else:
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
        if args.services:
            stop(manager)
            stop(core)
            # Standalone boot: no manager, no usable metadata or catalog.
            (state/'data').rename(state/'saved')
            (state/'runtime/pending.json').write_bytes(b'invalid')
            core = service('xray-service')
            wait_port(int(socks),core)
            with socket.create_connection((host,int(socks)),timeout=3) as sock:
                sock.sendall(bytes.fromhex('050100'))
                assert sock.recv(2,socket.MSG_WAITALL)==b'\x05\x00'
                sock.sendall(bytes.fromhex('0501000309')+b'localhost'+bytes.fromhex('01bb'))
                assert sock.recv(10,socket.MSG_WAITALL)[:2]==b'\x05\x00'
                with ssl.create_default_context(cafile=str(cert)).wrap_socket(sock,server_hostname='localhost') as secure:
                    secure.sendall(b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
                    assert secure.makefile('rb').read().endswith(b'192.0.2.1')
            (state/'saved').rename(state/'data')
            (state/'runtime/pending.json').unlink()
            manager = service('daemon','--supervised')
            verify(a,1)
            cli('stop')
            print('PASS: independent HTTPS boot from active.json without manager metadata')
        print('PASS: two listeners, one process, rejected second route restores both')
        print('PASS: first failure, no-op PID, A/B switch, rollback, automatic restore, restart, stop/start')


if __name__ == '__main__':
    main()
