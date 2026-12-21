"""Unix PTY check of the real Port Manager; never starts a public tunnel."""
import codecs
import pyte
import fcntl
import http.server
import os
import pathlib
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_HEAD(self):
        self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Content-Length','0'); self.end_headers()

if len(sys.argv)>1 and sys.argv[1]=='--fixture':
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    print(server.server_address[1],flush=True)
    server.serve_forever()
    raise SystemExit()

fixture=subprocess.Popen([sys.executable,'-u',__file__,'--fixture'],stdout=subprocess.PIPE,text=True)
port=fixture.stdout.readline().strip().encode()
master, slave = pty.openpty()
fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',35,100,0,0))
output = bytearray()
screen = pyte.Screen(100,35)
stream = pyte.Stream(screen)
decoder = codecs.getincrementaldecoder("utf8")("replace")
with tempfile.TemporaryDirectory() as directory:
    process = subprocess.Popen([str(pathlib.Path(sys.argv[1]).resolve()),'manager'],stdin=slave,stdout=slave,stderr=slave,env=dict(os.environ,TERM='xterm-256color',NO_COLOR='1',XDG_CONFIG_HOME=directory),start_new_session=True)
    os.close(slave)
    def collect_until(needle, seconds=10):
        deadline=time.monotonic()+seconds
        target=needle.decode()
        while target not in "\n".join(screen.display) and time.monotonic()<deadline:
            if select.select([master],[],[],.1)[0]:
                try:
                    chunk=os.read(master,65536);output.extend(chunk);stream.feed(decoder.decode(chunk))
                except OSError: break
        if target not in "\n".join(screen.display):
            raise AssertionError(f'Terminal did not render {needle!r}')
    try:
        collect_until(b'PORTSIDE')
        os.write(master,b'/'+port+b'\r');collect_until(b':'+port)
        os.write(master,b'\t'+b'\x1b[B'*5+b'S')
        collect_until(b'Confirm application services')
        assert b'Codewhere' in output and b'Options' in output and b'Settings' in output
        assert b'\x1b[38;2;' not in output, 'NO_COLOR rendered truecolor'
        os.write(master,b'\x1b');time.sleep(.2)
        os.write(master,b'K');collect_until(b'Terminate')
        os.write(master,b'n');time.sleep(.1);assert fixture.poll() is None
        os.write(master,b'K');time.sleep(.1);os.write(master,b'y')
        fixture.wait(timeout=5)
        os.write(master,b'q')
        process.wait(timeout=5);assert process.returncode==0
        while select.select([master],[],[],.1)[0]:
            try: output.extend(os.read(master,65536))
            except OSError: break
        assert b'\x1b[?1049l' in output, 'Alternate screen was not restored'
        print('PASS real terminal discovery, search, option navigation, sharing approval/cancel, process termination confirmation, NO_COLOR, clean exit and screen restoration')
    finally:
        if process.poll() is None: process.kill();process.wait(timeout=5)
        os.close(master)
        if fixture.poll() is None:fixture.terminate();fixture.wait(timeout=5)
