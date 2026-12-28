"""Run a two-daemon Linux loopback rehearsal with fresh private state."""
import argparse
import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.parse

HOST = "127.0.0.1"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        while data := self.request.recv(65536):
            self.request.sendall(data)


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            self.websocket()
            return
        if self.path not in ("/short", "/stream"):
            self.send_error(404)
            return
        stream = self.path == "/stream"
        body = b"data: ok\n\n" if stream else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "text/plain")
        self.send_header("Content-Length", str(len(body) * (2 if stream else 1)))
        self.end_headers()
        self.wfile.write(body)
        if stream:
            time.sleep(0.2)
            self.wfile.write(body)

    def websocket(self):
        # P5 fixture subset: masked, unfragmented short text and close frames.
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        while len(header := self.rfile.read(2)) == 2:
            opcode, length = header
            if opcode not in (0x81, 0x88) or not 128 <= length <= 253:
                return
            length -= 128
            mask = self.rfile.read(4)
            data = self.rfile.read(length)
            if len(mask) != 4 or len(data) != length:
                return
            self.wfile.write(bytes([opcode, length]) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
            if opcode == 0x88:
                return


@contextlib.contextmanager
def serve(server, handler):
    with server((HOST, 0), handler) as listener:
        listener.daemon_threads = True
        thread = threading.Thread(target=listener.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield listener.server_address[1]
        finally:
            listener.shutdown()
            thread.join()


def wait_for(probe, label, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.15)
    raise RuntimeError(f"timeout waiting for {label}")


def get(port, path):
    with contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=5)) as conn:
        conn.request("GET", path)
        result = conn.getresponse()
        return result.status, result.read(), result.getheader("Location")


@contextlib.contextmanager
def daemon(binary, root, name, record, ladder=False):
    home = root / name
    home.mkdir(mode=0o700)
    env = dict(os.environ, XDG_RUNTIME_DIR=str(home))
    with socket.socket() as a, socket.socket() as b, socket.socket() as c:
        for sock in (a, b, c):
            sock.bind((HOST, 0))
        node, gateway, mapping = [sock.getsockname()[1] for sock in (a, b, c)]
        if ladder:
            mapping = 21000
            with socket.socket() as check:
                check.bind((HOST, mapping))
        end = mapping + 599 if ladder else mapping
        record("pool", start=mapping, end=end)
        record("allocated", name=name, node=node, gateway=gateway, mapping=mapping)
        (home / "config.toml").write_text(f"""[daemon]
name = "{name}"
port = {node}
listen = ["{HOST}"]
mode = "{name}"
gateway = "{HOST}:{gateway}"
tcp_pool = [{mapping}, {end}]
""")

    def cli(*args):
        try:
            result = subprocess.run([binary / "nexcab", *args], env=env,
                                    text=True, capture_output=True, timeout=30)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{name} {args[0]} timed out") from None
        if result.returncode:
            if args == ("status",) and process.poll() is None:
                return ""
            if (args == ("service", "list") and result.returncode == 5
                    and "response_too_large" in result.stderr):
                raise OverflowError("response_too_large")
            raise RuntimeError(f"{name} {args[0]} failed ({result.returncode})")
        return result.stdout

    def ready():
        status = cli("status")
        if "daemon: running" in status and get(gateway, "/api/directory")[0] == 200:
            return field(status, "node_id")

    process = subprocess.Popen([binary / "nexcabd", "--home", home], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        record("started", name=name, pid=process.pid)
        identity = wait_for(ready, name)
        yield cli, node, gateway, mapping, identity, process.pid
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited during rehearsal")
    finally:
        global cleaning
        cleaning = True
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        try:
            code = process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait()
        cleaning = False
        record("stopped", name=name, exit_code=code)
        if code:
            raise RuntimeError(f"{name} exited with {code}")


def field(output, key):
    for line in output.splitlines():
        if line.startswith(key + ": "):
            return line.split(": ", 1)[1].strip()
    raise RuntimeError(f"missing {key}")


def run(args, root, record):
    with (serve(http.server.ThreadingHTTPServer, Upstream) as web,
          serve(socketserver.ThreadingTCPServer, Echo) as tcp,
          daemon(args.bin_dir, root, "passive", record) as owner,
          daemon(args.bin_dir, root, "active", record, args.ladder) as client):
        owner_cli, node, owner_gateway, _, identity, _ = owner
        cli, _, gateway, mapping, _, pid = client
        service = root / "smoke.toml"
        service.write_text(f"""name = "Stability"
visibility = "shared"
[[entries]]
id = "probe"
endpoint_type = "http_path"
endpoint = "/probe/"
upstream = "http://{HOST}:{web}/"
websocket = true
ws_allow_missing_origin = true
[[entries]]
id = "echo"
endpoint_type = "tcp_port"
upstream = "{HOST}:{tcp}"
""")
        owner_cli("service", "add", service)
        token = field(owner_cli("invite", "--mode", "mutual", "--ttl", "120"), "token")
        pin = "SHA256:" + base64.b64encode(bytes.fromhex(identity)).decode().rstrip("=")
        cli("join", f"{HOST}:{node}", "--token", token, "--pin", pin)
        record("joined")
        base = f"/api/node:{identity}/probe/"

        status, body, _ = get(owner_gateway, "/api/directory")
        entries = json.loads(body)["services"]
        if status != 200 or {e["entry_id"] for e in entries} != {"probe", "echo"}:
            raise RuntimeError("owner directory mismatch")
        expected = f"source_node_id={identity} entry_id=echo assigned_port={mapping} "
        wait_for(lambda: expected in cli("service", "list"), "remote directory projection")
        record("directory")
        wait_for(lambda: get(gateway, base + "short")[:2] == (200, b"ok"), "HTTP forwarding")
        status, _, location = get(gateway, f"/tcp/node:{identity}/echo")
        target = urllib.parse.urlsplit(location or "")
        if status != 302 or target.hostname != HOST or target.port != mapping:
            raise RuntimeError(f"unexpected TCP mapping (HTTP {status})")
        with socket.create_connection((HOST, mapping), timeout=5) as conn:
            conn.sendall(b"probe")
            if conn.makefile("rb").read(5) != b"probe":
                raise RuntimeError("mapped TCP echo failed")
        record("forwarding", http=web, tcp=tcp)
        if args.ladder:
            from ladder import staircase, limits
            limits(mapping, record, wait_for)
            staircase(owner_cli, cli, root, tcp, pid, identity, record, wait_for)
        subprocess.run(["node", Path(__file__).with_name("load.mjs"), str(pid),
                        f"http://{HOST}:{gateway}{base}", str(mapping), str(args.seconds),
                        args.output / "load"], check=True, timeout=args.seconds + 90)
        record("load_complete")
        if args.faults:
            from faults import exercise
            exercise(owner, client, root, web, record, wait_for, get, field, pin)


cleaning = False
cancelled = False


def interrupted(signum, frame):
    global cancelled
    cancelled = True
    if cleaning:
        return
    raise InterruptedError(f"signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ladder", action="store_true")
    parser.add_argument("--faults", action="store_true")
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("seconds", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 86400:
        parser.error("seconds must be positive")
    args.bin_dir = args.bin_dir.resolve()
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    args.output.mkdir(mode=0o700)
    with (args.output / "events.jsonl").open("x") as log:
        def record(event, **data):
            print(json.dumps(dict(event=event, monotonic=time.monotonic(), **data)), file=log, flush=True)
        try:
            with tempfile.TemporaryDirectory(prefix="nx-smoke-", dir=args.output.resolve().parent) as directory:
                record("begin", root=directory, seconds=args.seconds)
                run(args, Path(directory), record)
                if cancelled:
                    raise InterruptedError()
        except BaseException as error:
            record("failed", error=type(error).__name__)
            raise
        record("complete")


if __name__ == "__main__":
    main()
