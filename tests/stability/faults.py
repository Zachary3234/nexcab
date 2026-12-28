"""Validate directional access on the original loopback SSH connection."""
import os
import time
from pathlib import Path
import socket


def session(pid, port):
    proc = Path("/proc") / str(pid)
    remote = f"0100007F:{port:04X}"
    sockets = set()
    for fd in (proc / "fd").iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    matches = [row[9] for line in (proc / "net/tcp").read_text().splitlines()[1:]
               if (row := line.split())[2] == remote and row[3] == "01"
               and f"socket:[{row[9]}]" in sockets]
    if len(matches) != 1:
        raise RuntimeError("expected exactly one established peer connection")
    return matches[0]


def exercise(owner, client, root, web, record, wait, get, field, pin):
    owner_cli, node, owner_gateway, _, identity, _ = owner
    cli, _, gateway, mapping, caller, pid = client
    reverse = root / "reverse.toml"
    reverse.write_text(f'''visibility = "shared"
[[entries]]
id = "reverse"
endpoint_type = "http_path"
endpoint = "/reverse/"
upstream = "http://127.0.0.1:{web}/"
''')
    cli("service", "add", reverse)
    path = f"/api/node:{identity}/probe/short"
    back = f"/api/node:{caller}/reverse/short"
    wait(lambda: get(owner_gateway, back)[:2] == (200, b"ok"), "reverse call")
    original = session(pid, node)
    record("bidirectional", socket_inode=original)
    owner_cli("service", "disable", "smoke")
    wait(lambda: get(gateway, path)[0] in (403, 404), "directory removal")
    owner_cli("service", "enable", "smoke")
    wait(lambda: get(gateway, path)[:2] == (200, b"ok"), "directory recovery")
    record("directory_recovered")
    wait(lambda: f"entry_id=echo assigned_port={mapping} mode=auto state=active" in
         cli("service", "list"), "TCP mapping recovery")
    with socket.create_connection(("127.0.0.1", mapping), timeout=5) as conn:
        conn.sendall(b"x")
        if conn.recv(1) != b"x":
            raise RuntimeError("TCP not active before revocation")
        owner_cli("remove", caller, "--direction", "inbound")
        returned = time.monotonic()
        first = get(gateway, path)[0]
        record("first_after_revoke", http=first)
        if first not in (403, 404):
            raise RuntimeError("new request not rejected")
        # The internal five-second timer starts before the CLI returns.
        # Observe external EOF separately, including loopback propagation.
        conn.settimeout(max(0, returned + 6 - time.monotonic()))
        try:
            if conn.recv(1):
                raise RuntimeError("unexpected data after revocation")
        except ConnectionResetError:
            pass
        elapsed = time.monotonic() - returned
        record("tcp_closed", after_cli_seconds=elapsed)
        if elapsed > 6:
            raise RuntimeError("external TCP close was late")
    denied = get(gateway, path)[0]
    if denied not in (403, 404) or get(owner_gateway, back)[:2] != (200, b"ok"):
        raise RuntimeError(f"directional denial or reverse call failed ({denied})")
    if session(pid, node) != original:
        raise RuntimeError("peer session replaced during revocation")
    record("revoked", http=denied, reverse=200, socket_inode=original)
    token = field(owner_cli("invite", "--mode", "outbound", "--ttl", "120"), "token")
    joined = cli("join", f"127.0.0.1:{node}", "--token", token, "--pin", pin)
    record("renewal", state=field(joined, "state"))
    if field(joined, "state") != "committed":
        raise RuntimeError("renewal did not commit")
    previous = None

    def renewed():
        nonlocal previous
        code, body, _ = get(gateway, path)
        if code != previous:
            record("renewal_http", status=code, mapped="entry_id=echo " in cli("service", "list"))
            previous = code
        return (code, body) == (200, b"ok")

    wait(renewed, "renewed HTTP access", 45)
    wait(lambda: "entry_id=echo " in cli("service", "list"), "renewed TCP projection")
    assigned = cli("service", "show", f"{identity}:echo")
    if field(assigned, "state") != "active" or field(assigned, "mode") != "auto":
        raise RuntimeError("renewed TCP mapping not active")
    port = int(field(assigned, "assigned_port"))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(b"y")
        if conn.recv(1) != b"y":
            raise RuntimeError("TCP not restored")
    if session(pid, node) != original:
        raise RuntimeError("peer session replaced during renewal")
    record("reauthorized", port=port, socket_inode=original)
