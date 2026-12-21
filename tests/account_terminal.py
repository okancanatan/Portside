"""Unix terminal integration against an explicitly provided disposable API fixture.
The transport is a local process fixture, not a live Cloudflare tunnel.
"""
import codecs
import fcntl
import http.server
import json
import os
import pathlib
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import urllib.request
import pyte

if len(sys.argv)>1 and sys.argv[1]=='--app-fixture':
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_HEAD(self):
            self.send_response(200);self.send_header('Content-Type','text/html');self.send_header('Content-Length','0');self.end_headers()
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    print(server.server_address[1],flush=True);server.serve_forever();raise SystemExit()

binary=str(pathlib.Path(sys.argv[1]).resolve())
origin=os.environ['PORTSIDE_ACCOUNT_FIXTURE_ORIGIN']
control=os.environ['PORTSIDE_ACCOUNT_APPROVAL_ORIGIN']
assert origin.startswith('http://127.0.0.1:') and control.startswith('http://127.0.0.1:')
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def request(path,data=None):
    req=urllib.request.Request(control+path,data=None if data is None else json.dumps(data).encode(),headers={'Content-Type':'application/json'})
    return json.load(opener.open(req,timeout=10))
app=subprocess.Popen([sys.executable,'-u',__file__,'--app-fixture'],stdout=subprocess.PIPE,text=True)
port=app.stdout.readline().strip().encode()
master,slave=pty.openpty();fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',40,110,0,0))
screen=pyte.Screen(110,40);stream=pyte.Stream(screen);decoder=codecs.getincrementaldecoder('utf8')('replace')
with tempfile.TemporaryDirectory(prefix='portside-account-terminal-') as directory:
    root=pathlib.Path(directory);counter=root/'tunnel-starts';pidfile=root/'tunnel.pid';tools=root/'tools';tools.mkdir()
    transport=tools/'cloudflared'
    transport.write_text('#!'+sys.executable+"\nimport os,sys,time\nif '--version' in sys.argv: print('cloudflared version terminal-fixture');sys.exit(0)\nopen(os.environ['PORTSIDE_TEST_STARTS'],'a').write('start\\n')\nopen(os.environ['PORTSIDE_TEST_PID'],'w').write(str(os.getpid()))\nprint('https://native-fixture.trycloudflare.com',file=sys.stderr,flush=True)\ntime.sleep(90)\n")
    transport.chmod(0o700)
    env=dict(os.environ,XDG_CONFIG_HOME=directory,XDG_DATA_HOME=directory,TERM='xterm-256color',NO_COLOR='1',PATH=str(tools),PORTSIDE_TEST_STARTS=str(counter),PORTSIDE_TEST_PID=str(pidfile))
    subprocess.run([binary,'auth','configure-development',origin],env=env,check=True,capture_output=True,text=True)
    manager=subprocess.Popen([binary,'manager'],stdin=slave,stdout=slave,stderr=slave,env=env,start_new_session=True);os.close(slave)
    def text():return '\n'.join(screen.display)
    def wait_for(needle,seconds=15):
        deadline=time.monotonic()+seconds
        while needle not in text() and time.monotonic()<deadline:
            if select.select([master],[],[],.1)[0]:
                try:stream.feed(decoder.decode(os.read(master,65536)))
                except OSError:break
        assert needle in text(),f'Terminal did not render {needle!r}'
    def send(value):os.write(master,value)
    try:
        wait_for('PORTSIDE');send(b'/'+port+b'\r');wait_for(':'+port.decode())
        send(b'a');send(b'e');wait_for('Code: ')
        code=re.search(r'Code: ([A-Z2-9]{6})',text()).group(1)
        request('/approve',{'code':code});wait_for('Codewhere development account user_PortsideClientFixture')
        send(b'\x1b');time.sleep(.1);send(b'\t'+b'\x1b[B'*5+b'S');wait_for('Confirm application services');send(b'\r')
        wait_for('https://native-fixture.trycloudflare.com')
        send(b'd');wait_for('Codewhere Redirect');send(b'native-terminal-fixture\r')
        wait_for('https://portside.codewhere.dev/native-terminal-fixture')
        assert request('/resolve?slug=native-terminal-fixture')['status']==302
        assert counter.read_text().splitlines()==['start'], 'Redirect creation restarted the tunnel'
        send(b'd');wait_for('Existing slugs stay unchanged.');send(b'renamed\r');wait_for('Codewhere updated:')
        assert request('/resolve?slug=native-terminal-fixture')['status']==302
        assert request('/resolve?slug=native-terminal-fixturerenamed')['status']==404
        send(b'a');wait_for('Destination: https://native-fixture.trycloudflare.com')
        send(b'E');wait_for('Codewhere extended:')
        send(b'v');wait_for('Codewhere revoked:')
        assert request('/resolve?slug=native-terminal-fixture')['status']==404
        assert counter.read_text().splitlines()==['start'], 'Redirect management restarted the tunnel'
        os.kill(int(pidfile.read_text()),0)
        send(b'l');wait_for('Signed out; local credentials removed.')
        send(b'\x1b');time.sleep(.1);send(b'x');wait_for('Sharing stopped');send(b'q');manager.wait(timeout=5)
        assert manager.returncode==0
        for file in root.rglob('*.json'):
            content=file.read_text();assert not any(prefix in content for prefix in ['psa_','psr_','psd_']), 'Credentials leaked to local JSON configuration'
        print('PASS actual terminal ephemeral device login, existing Express attachment without restart, extension, redirect-only revocation, sign-out, local stop and no plaintext token storage (router/Clerk/transport fixtures; not live Clerk/Cloudflare).')
    finally:
        if manager.poll() is None:manager.kill();manager.wait(timeout=5)
        os.close(master)
        if app.poll() is None:app.terminate();app.wait(timeout=5)
