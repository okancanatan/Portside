"""Exercise a built Portside binary with local fixtures; --public also opens a Quick Tunnel."""
import argparse
import concurrent.futures
import hashlib
import http.server
import json
import os
import pathlib
import queue
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("binary", type=pathlib.Path)
parser.add_argument("--public", action="store_true")
args = parser.parse_args()
binary = str(args.binary.resolve())
marker = "portside-integration-fixture"
account_api_calls = []
sandbox = tempfile.TemporaryDirectory(prefix="portside-smoke-")
test_env = dict(os.environ, XDG_CONFIG_HOME=sandbox.name, XDG_DATA_HOME=sandbox.name, APPDATA=sandbox.name, LOCALAPPDATA=sandbox.name)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        account_api_calls.append(self.path)
        self.rfile.read(int(self.headers.get('Content-Length','0')))
        body=b'{"error":"fixture_should_not_be_called"}'
        self.send_response(400);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/nested/route")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            import base64
            accept = base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.write(b"\x81\x02ok")
            self.wfile.flush()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len((marker + ":" + self.path).encode())))
        self.send_header("Set-Cookie", "fixture=ok; Path=/; SameSite=Lax")
        self.end_headers()
        self.wfile.write((marker + ":" + self.path).encode())


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
backend = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=backend.serve_forever, daemon=True).start()
backend_id = f"tcp/127.0.0.1:{backend.server_address[1]}"
database = socket.socket()
database.bind(("127.0.0.1", 0)); database.listen()
database_id = f"tcp/127.0.0.1:{database.getsockname()[1]}"
port = server.server_address[1]
listener_id = f"tcp/127.0.0.1:{port}"


def command(*values, env=None, check=True):
    return subprocess.run([binary, *values], capture_output=True, text=True, timeout=30, env=test_env if env is None else env, check=check)


def mcp_request(process, request):
    process.stdin.write(json.dumps(request) + "\n")
    process.stdin.flush()
    return json.loads(process.stdout.readline())


try:
    services = json.loads(command("scan", "--json").stdout)
    service = next(s for s in services if s["id"] == listener_id)
    assert service["local_url"] == f"http://127.0.0.1:{port}"
    assert any(p["pid"] == os.getpid() for p in service["processes"])
    assert service["http_status"] == 200
    assert json.loads(command("inspect", listener_id).stdout)["id"] == listener_id
    analysis = json.loads(command("app", listener_id).stdout)
    candidates = {s["service_id"]: s for s in analysis["candidates"]}
    assert candidates[backend_id]["eligible"]
    assert not candidates[database_id]["eligible"]
    assert command("share", listener_id, check=False).returncode != 0
    assert command("share", listener_id, "--route", "/api=" + backend_id, "--route", "/api=" + listener_id, "--yes", check=False).returncode != 0
    print("PASS local HTTP discovery, process ownership, exact-ID inspection, grouping, non-HTTP exclusion, approval and route conflict enforcement")

    with tempfile.TemporaryDirectory() as directory:
        env = dict(os.environ, XDG_CONFIG_HOME=directory, APPDATA=directory, LOCALAPPDATA=directory)
        path = pathlib.Path(directory) / "client.json"
        path.write_text('{"mcpServers":{"existing":{"command":"keep"}}}')
        command("install", "--mcp-config", str(path), env=env)
        data = json.loads(path.read_text())
        assert data["mcpServers"]["existing"]["command"] == "keep"
        assert data["mcpServers"]["portside"]["args"] == ["mcp"]
        credentials = pathlib.Path(directory) / "fixture-credentials.json"
        credentials.write_text("{}")
        def add(name):
            command("provider", "add", name, "--tunnel", "00000000-0000-0000-0000-000000000000", "--hostname", f"{name}.example.com", "--credentials", str(credentials), env=env)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            list(pool.map(add, ["first", "second"]))
        providers = json.loads(command("provider", "list", env=env).stdout)["configured"]
        assert set(providers) == {"first", "second"}
        command("install", "--update-checks=true", env=env)
        command("install", "--update-checks=false", env=env)
        assert "Not connected" in command("auth", "status", env=env).stdout
        assert command("auth", "connect", env=env, check=False).returncode != 0
        legacy = next(pathlib.Path(directory).rglob('config.json'))
        original = legacy.read_bytes()
        command('auth','configure-development',f'http://127.0.0.1:{port}',env=env)
        assert legacy.read_bytes() == original, 'Account setup changed the independent provider config'
        if sys.platform.startswith('linux'):
            unavailable = dict(env,DBUS_SESSION_BUS_ADDRESS='unix:path='+str(pathlib.Path(directory)/'no-secret-service'))
            result=command('auth','connect','--no-browser',env=unavailable,check=False)
            assert result.returncode != 0 and 'secure' in result.stderr.lower()
            assert not account_api_calls and 'Code:' not in result.stdout, 'Authorization started without usable secure storage'
        command('auth','sign-out','--local-only',env=env)
        assert legacy.read_bytes() == original
        for metadata in pathlib.Path(directory).rglob('codewhere-state.json'):
            assert not any(prefix in metadata.read_text() for prefix in ['psa_','psr_','psd_'])
        print("PASS isolated installation, MCP config preservation, concurrent provider edits, preferences, optional auth")

    process = subprocess.Popen([binary, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=test_env)
    try:
        init = mcp_request(process, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}}})
        assert init["result"]["serverInfo"]["name"] == "portside"
        process.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        process.stdin.flush()
        tools = mcp_request(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert "start_sharing" not in {t["name"] for t in tools["result"]["tools"]}
        discovered = mcp_request(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "discover_ports", "arguments": {}}})
        assert not discovered["result"]["isError"]
        assert any(s["id"] == listener_id for s in json.loads(discovered["result"]["content"][0]["text"]))
        invalid = mcp_request(process, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "inspect_service", "arguments": {"id": listener_id, "unexpected": True}}})
        assert invalid["result"]["isError"]
        account=mcp_request(process,{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"codewhere_profile","arguments":{}}})
        assert account['result']['isError']
        local=mcp_request(process,{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"discover_ports","arguments":{}}})
        assert not local['result']['isError'], 'Optional account failure broke independent MCP discovery' 
    finally:
        process.stdin.close()
        process.wait(timeout=10)
        assert process.returncode == 0
    print("PASS real stdio MCP negotiation, notification handling, discovery, permissions, validation, EOF cleanup")

    if os.name == "posix":
        with tempfile.TemporaryDirectory() as directory:
            executable = pathlib.Path(directory) / "cloudflared"
            pidfile = pathlib.Path(directory) / "child.pid"
            executable.write_text("#!" + sys.executable + "\nimport os,sys,time\nif '--version' in sys.argv: print('cloudflared version lifecycle-fixture'); sys.exit(0)\nopen(os.environ['PORTSIDE_TEST_PID'],'w').write(str(os.getpid()))\ntime.sleep(60)\n")
            executable.chmod(0o700)
            env = dict(test_env, PATH=directory, PORTSIDE_TEST_PID=str(pidfile))
            owner = subprocess.Popen([binary, 'share', listener_id, '--primary-only', '--yes'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            try:
                deadline = time.monotonic() + 10
                while not pidfile.exists() and time.monotonic() < deadline:
                    if owner.poll() is not None: raise RuntimeError(owner.stderr.read())
                    time.sleep(.05)
                assert pidfile.exists(), 'Transport fixture did not start'
                child_pid = int(pidfile.read_text())
                owner.kill(); owner.wait(timeout=5)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try: os.kill(child_pid, 0)
                    except ProcessLookupError: break
                    time.sleep(.05)
                else: raise AssertionError('Owned tunnel survived abrupt Portside termination')
            finally:
                if owner.poll() is None: owner.kill(); owner.wait(timeout=5)
            print('PASS owned tunnel cleanup after abrupt parent termination (local process fixture)')

    if args.public:
        process = subprocess.Popen([binary, "share", listener_id, "--strip-route", "/backend=" + backend_id, "--yes"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=test_env)
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(line) for line in process.stdout], daemon=True).start()
        url = None
        try:
            deadline = time.monotonic() + 70
            while time.monotonic() < deadline:
                try:
                    status = json.loads(lines.get(timeout=1))
                except queue.Empty:
                    if process.poll() is not None:
                        raise RuntimeError(process.stderr.read())
                    continue
                if status["connection"] == "stopped":
                    raise RuntimeError(status)
                if status["public_url"] and status["connection"] == "connected":
                    url = status["public_url"]
                    break
            assert url, "Tunnel did not connect in 70 seconds"
            print("Assigned public fixture URL:", url, flush=True)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for path in ["/", "/assets/main.js", "/nested/route", "/api/data", "/redirect", "/backend/ping"]:
                for attempt in range(45):
                    try:
                        response = opener.open(url + path, timeout=10)
                        body = response.read().decode()
                        assert marker in body
                        if path == "/backend/ping": assert marker + ":/ping" in body
                        assert response.headers["Set-Cookie"] == "fixture=ok; Path=/; SameSite=Lax"
                        break
                    except (urllib.error.URLError, AssertionError):
                        if attempt == 44:
                            raise
                        time.sleep(1)
            # Verify the actual WebSocket upgrade and a server frame through the provider.
            import ssl
            from urllib.parse import urlsplit
            host = urlsplit(url).hostname
            with socket.create_connection((host, 443), timeout=10) as raw:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as connection:
                    connection.sendall((f"GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").encode())
                    data = b""
                    while b"\r\n\r\n" not in data or b"\x81\x02ok" not in data:
                        part = connection.recv(4096)
                        assert part, data
                        data += part
                    assert b"101 Switching Protocols" in data
            deadline = time.monotonic() + 25
            healthy = False
            while time.monotonic() < deadline:
                try: current = json.loads(lines.get(timeout=1))
                except queue.Empty: continue
                if current.get('public_reachable') is True: healthy = True; break
            assert healthy, 'Portside public transport check did not pass'
            print("PASS live multi-service Quick Tunnel HTTPS access, assets, nested/API paths, redirect, cookies, WebSocket upgrade and public transport check")
        finally:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=10)
            assert process.returncode == 0, process.stderr.read()
        if url:
            try:
                response = opener.open(url, timeout=10)
                assert marker not in response.read().decode(), "Fixture remains accessible after stopping tunnel"
            except urllib.error.URLError:
                pass
            print("PASS public fixture inaccessible after tunnel shutdown")
finally:
    server.shutdown()
    server.server_close()
    backend.shutdown()
    backend.server_close()
    database.close()
    sandbox.cleanup()
