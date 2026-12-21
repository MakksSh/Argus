#!/usr/bin/env python3
"""Local API acceptance with disposable credentials and synthetic inputs only."""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as root:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        host = '127.0.0.1:%s' % sock.getsockname()[1]
    env = dict(ARGUS_WORKDIR=root, ARGUS_WEB=host)
    password = secrets.token_hex(20)
    subprocess.run([binary, 'web-password'], input=password.encode(), env=env, check=True)
    assert password not in Path(root,'config/secrets.json').read_text()
    public = 'https://panel.example'
    subprocess.run([binary, 'web-proxy', public, '127.0.0.1'], env=env, check=True)
    manager = subprocess.Popen([binary, 'daemon'], env=env)
    try:
        for _ in range(300):
            if Path(root,'argus.sock').is_socket(): break
            assert manager.poll() is None
            time.sleep(.02)
        headers = {'Content-Type':'application/json','Origin':'http://'+host}
        def request(path, data=None, code=200, method=None, extra=None):
            conn = http.client.HTTPConnection(host, timeout=10)
            conn.request(method or ('GET' if data is None else 'POST'), '/api/v1/'+path,
                         None if data is None else json.dumps(data), headers | (extra or {}))
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
            assert resp.status == code, (path, resp.status, code)
            assert password.encode() not in raw and b'vless://' not in raw and b'outbound' not in raw
            if path in ('login','logout') and code == 200:
                assert ('; Secure' in resp.getheader('Set-Cookie')) == (headers['Origin'] == public)
            if path == 'login' and code == 200:
                cookie = resp.getheader('Set-Cookie')
                assert 'HttpOnly' in cookie and 'SameSite=Strict' in cookie
                headers['Cookie'] = cookie.split(';')[0]
            return json.loads(raw)
        direct = headers.copy()
        headers.update({'Host':'panel.example', 'Origin':public, 'X-Forwarded-Proto':'https'})
        request('status', code=401)
        request('status', code=403, extra={'X-Forwarded-Proto':'http'})
        request('login', {'password':password}, 403, extra={'Origin':'http://'+host})
        request('login', {'password':password})
        request('status', code=401, extra={'Host':host})
        csrf = request('status')['csrf']
        request('logout', {}, 403)
        request('logout', {}, extra={'X-CSRF-Token':csrf})
        request('status', code=401)
        print('PASS: trusted domain, HTTPS cookie, direct session isolation, origin, CSRF, logout')
        headers = direct
        request('status', code=401)
        request('login', {'password':password},403,extra={'Origin':'https://example.invalid'})
        request('login', {'password':'wrong'},401)
        request('login', {'password':password})
        def status():
            current = request('status')
            return current, {k:current[k] for k in ('revision','generation')}
        current,guard = status()
        request('runtime/apply', guard,403)
        headers['X-CSRF-Token'] = current['csrf']
        fixture = Path('testdata/subscriptions/mixed.txt').read_text()
        for source in ['one','two']:
            request('subscriptions/'+source,guard|{'text':fixture},method='PUT')
            request('subscriptions/'+source,guard|{'text':fixture},409,'PUT')
            current,guard = status()
        assert len(current['nodes'])==2 and len(current['subscriptions'])==2
        assert all(n['sources']==['one','two'] for n in current['nodes'])
        for i,name in enumerate(['west','east']):
            route = dict(name=name,port=21001+i,listen='127.0.0.1',relay='127.0.0.1',node=current['nodes'][i]['id'])
            request('routes/'+name,guard|route,method='PUT')
            current,guard = status()
        assert len(current['desired'])==2 and not current['confirmed']
        request('subscriptions/one',guard,method='DELETE')
        current,guard = status()
        request('subscriptions/two',guard,409,'DELETE')
        request('subscriptions/two',guard|{'text':'bad input'},422,'PUT')
        current,guard = status()
        assert len(current['nodes'])==2
        result = subprocess.run([binary, 'test'],env=env,capture_output=True)
        assert result.returncode != 0 and status()[0]['error'], 'CLI check failure not visible'
        request('logout',guard)
        request('status',code=401)
        print('PASS: auth, origin, CSRF, revision, shared nodes, source deletion, bad import, logout')
    finally:
        manager.terminate()
        manager.wait(timeout=10)
