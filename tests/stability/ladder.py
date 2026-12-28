"""Optional real TCP mapping and connection limits for the Linux smoke test."""
import contextlib
import errno
import os
from pathlib import Path
import socket
import time


def resources(pid):
    proc = Path("/proc") / str(pid)
    stat = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    return dict(pid=pid, fds=len(list((proc / "fd").iterdir())),
                rss_kib=int(stat[21]) * os.sysconf("SC_PAGE_SIZE") // 1024,
                threads=int(stat[17]), cpu_ticks=int(stat[11]) + int(stat[12]))


def listeners(pid):
    proc = Path("/proc") / str(pid)
    sockets = set()
    for fd in (proc / "fd").iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    rows = [row.split() for row in (proc / "net/tcp").read_text().splitlines()[1:]]
    return {int(row[1].split(":")[1], 16) for row in rows
            if row[3] == "0A" and row[1].startswith("0100007F:")
            and "socket:[" + row[9] + "]" in sockets}


def staircase(owner, client, root, port, pid, identity, record, wait):
    group = root / "idle.toml"
    initial = listeners(pid)

    def sample(count):
        def ready():
            current = listeners(pid)
            return initial <= current and len(current - initial) == count
        try:
            wait(ready, "idle listeners", 45)
        finally:
            record("listeners", requested=count, actual=len(listeners(pid) - initial),
                   **resources(pid))
        time.sleep(1)
        try:
            rows = client("service", "list").splitlines()
            active = [line for line in rows if " entry_id=idle" in line and " state=active " in line]
        except OverflowError:
            if count != 500:
                raise
            record("list_rejected", reason="response_too_large", count=count)
            active = set()
            for i in range(count):
                entry = f"idle{i}"
                output = client("service", "show", f"{identity}:{entry}")
                fields = dict(line.split(": ", 1) for line in output.splitlines())
                if (fields["entry_id"] != entry or fields["source_node_id"] != identity
                        or fields["state"] != "active"):
                    raise RuntimeError("incorrect individual mapping")
                active.add(int(fields["assigned_port"]))
            if active != listeners(pid) - initial:
                raise RuntimeError("mapping ports disagree with owned sockets")
        if len(active) != count or not ready():
            raise RuntimeError("inconsistent active mappings")
        record("idle", count=count, **resources(pid))

    sample(0)
    for count in (100, 500):
        group.write_text('visibility = "shared"\n' + ''.join(
            f'[[entries]]\nid = "idle{i}"\nendpoint_type = "tcp_port"\n'
            f'upstream = "127.0.0.1:{port}"\n' for i in range(count)))
        owner("service", "add" if count == 100 else "update", group)
        sample(count)
    owner("service", "remove", "idle")
    sample(0)


def limits(port, record, wait):
    def connect():
        return socket.create_connection(("127.0.0.1", port), timeout=3)

    with contextlib.ExitStack() as stack:
        live = []
        for i in range(16):
            conn = stack.enter_context(connect())
            conn.sendall(b"x")
            if conn.recv(1) != b"x":
                raise RuntimeError("premature TCP refusal")
            live.append(conn)
            if i >= 14:
                record("accepted", concurrent=len(live))
        with connect() as extra:
            try:
                extra.sendall(b"x")
                if extra.recv(1):
                    raise RuntimeError("TCP service limit exceeded")
            except ConnectionResetError:
                pass
        for conn in live:
            conn.sendall(b"y")
            if conn.recv(1) != b"y":
                raise RuntimeError("in-flight TCP lost during rejection")
        record("rejected", concurrent=17)

    def recovered():
        try:
            return half_close()
        except OSError as error:
            if error.errno not in (errno.ENOTCONN, errno.EPIPE, errno.ECONNRESET):
                raise
            record("release_pending", errno=error.errno)
            return False

    def half_close():
        with connect() as conn:
            conn.sendall(b"z")
            conn.shutdown(socket.SHUT_WR)
            return conn.recv(1) == b"z" and conn.recv(1) == b""
    wait(recovered, "TCP half close after limit")
    record("recovered", half_close=True)
