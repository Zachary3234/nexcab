"use strict";
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const H = require("./upgrade.js");
const {
  EXIT_REJECTED,
  EXIT_BLOCKED,
  syncWait,
  fail,
} = require("./upgrade_common.js");

const DEFAULT_GATEWAY_HOST = "127.0.0.1";

const DEFAULT_GATEWAY_PORT = 5080;

function windowsService(ctx, state = require("./upgrade_windows.js").windowsPlatform().serviceStatus()) {
  if (!state) return { ownership: "absent" };
  const paths = /^"([^"]+)" +"([^"]+)" +"([^"]+)"$/.exec(state.command || "");
  const expected = [path.join(ctx.programDir, "NexCabService.exe"), path.join(ctx.programDir, "bin", "nexcabd.exe"), ctx.home || ""];
  if (!paths || expected.some((value, index) => paths[index + 1].toUpperCase() !== value.toUpperCase())) {
    return { ownership: "foreign" };
  }
  const accountOwned = windowsQuery(`
    $account = New-Object Security.Principal.NTAccount($env:NEXCAB_PROBE_ACCOUNT)
    ConvertTo-Json ($account.Translate([Security.Principal.SecurityIdentifier]).Value -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
  `, { NEXCAB_PROBE_ACCOUNT: state.account });
  if (!accountOwned) return { ownership: "foreign" };
  const active = state.state === 4 ? "active" : state.state === 1 ? "inactive" : "unknown";
  const pid = active === "active" && state.pid > 0 ? windowsQuery(`
    $children = @(Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + [int]$env:NEXCAB_PROBE_PARENT) |
      Where-Object { [string]::Equals($_.ExecutablePath, $env:NEXCAB_PROBE_DAEMON, [StringComparison]::OrdinalIgnoreCase) })
    if ($children.Count -eq 1) { [int]$children[0].ProcessId } else { 0 }
  `, { NEXCAB_PROBE_PARENT: String(state.pid), NEXCAB_PROBE_DAEMON: expected[1] }) : 0;
  return { ownership: "owned", active, enabled: state.enabled, pid };

}

function isManaged(service) {
  return H.WINDOWS ? service.ownership === "owned" : service.managed_by_systemd;
}

function unitState(ctx) {
  if (H.WINDOWS) return windowsService(ctx);
  if (!ctx.unitPath || !fs.existsSync(ctx.unitPath)) return { ownership: "absent", unitPath: ctx.unitPath };
  const ownership = H.unitOwnership(ctx.unitPath, ctx.programDir, ctx.home);
  return { ownership: ownership.state, unitPath: ctx.unitPath };
}

// Recheck current unit ownership immediately before any start/stop/delete:
// installer marker + regular non-symlink file + ExecStart pointing at this
// installation's program directory. Historical service state is never
// sufficient; foreign or replaced units are never controlled.
function unitControllable(ctx) {
  if (H.WINDOWS) {
    const state = windowsService(ctx);
    return { owned: state.ownership === "owned", state: state.ownership, detail: "Windows service ownership cannot be proven" };
  }
  if (!ctx.unitPath || !ctx.programDir) {
    return { owned: false, state: "unknown", detail: "the service unit path is unknown" };
  }
  const state = H.unitOwnership(ctx.unitPath, ctx.programDir, ctx.home);
  if (state.state !== "owned") {
    return {
      owned: false,
      state: state.state,
      detail: `the service unit ${ctx.unitPath} is not owned by this installation (${state.state}); refusing to control it`,
    };
  }
  return { owned: true, state: "owned", detail: "" };
}

// --- preflight ------------------------------------------------------------------

const PY_PORT_FREE = `
import json, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
family = socket.AF_INET6 if ":" in host else socket.AF_INET
sock = socket.socket(family, socket.SOCK_STREAM)
# A port in TIME_WAIT from an earlier stopped listener is not an occupant; a
# live listening socket still makes bind fail. This keeps the preflight check
# about actual port occupancy.
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    if family == socket.AF_INET6:
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError:
            pass
    sock.bind((host, port))
    print(json.dumps({"free": True}))
except OSError:
    print(json.dumps({"free": False}))
finally:
    sock.close()
`;

// Parse [daemon].gateway exactly like the daemon: a numeric IP:port string;
// when the config has no [daemon] table or no gateway field the daemon uses
// the default 127.0.0.1:5080 (never skip the default port). Returns
// { ok, host, port, probeHost, configured, detail }.
function parseGatewayAddress(config) {
  const daemon = (config && config.daemon) || {};
  const hasGateway = Object.prototype.hasOwnProperty.call(daemon, "gateway");
  if (!hasGateway) {
    return {
      ok: true,
      host: DEFAULT_GATEWAY_HOST,
      probeHost: DEFAULT_GATEWAY_HOST,
      port: DEFAULT_GATEWAY_PORT,
      configured: false,
      detail: "default",
    };
  }
  const raw = daemon.gateway;
  if (typeof raw !== "string") {
    return { ok: false, detail: "daemon.gateway must be a numeric IP:port string", configured: true };
  }
  const text = raw.trim();
  let host = "";
  let portText = "";
  if (text.startsWith("[")) {
    const close = text.indexOf("]");
    if (close < 0 || text[close + 1] !== ":") {
      return { ok: false, detail: `invalid daemon.gateway: ${raw}`, configured: true };
    }
    host = text.slice(1, close);
    portText = text.slice(close + 2);
  } else {
    const colon = text.lastIndexOf(":");
    if (colon <= 0) {
      return { ok: false, detail: `invalid daemon.gateway: ${raw}`, configured: true };
    }
    host = text.slice(0, colon);
    portText = text.slice(colon + 1);
    if (host.includes(":")) {
      return { ok: false, detail: `invalid daemon.gateway: ${raw}`, configured: true };
    }
  }
  if (!/^\d+$/.test(portText)) {
    return { ok: false, detail: `invalid daemon.gateway port: ${raw}`, configured: true };
  }
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    return { ok: false, detail: `invalid daemon.gateway port: ${raw}`, configured: true };
  }
  const family = net.isIP(host);
  if (family !== 4 && family !== 6) {
    return { ok: false, detail: `daemon.gateway host must be a numeric IP: ${raw}`, configured: true };
  }
  const probeHost =
    host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host;
  return { ok: true, host, probeHost, port, configured: true, detail: raw };
}

function portFree(host, port) {
  if (!port || port === 0) return true;
  const result = H.pythonRun(PY_PORT_FREE, [host, String(port)], {
    exitClass: EXIT_REJECTED,
  });
  return result.free;
}

function gatewayPortFree(gateway) {
  if (!gateway || !gateway.ok || gateway.port === 0) return true;
  return portFree(gateway.host, gateway.port);
}

// List PIDs owning a LISTEN socket on `port` bound to the configured local
// address (or wildcard) from /proc/net/tcp{,6}: the socket inode is matched
// against/ proc/<pid>/fd so a different address on the same port (or another
// process listening on a different interface) is never mistaken for the
// configured daemon listener.
const PY_LISTENER_PIDS = `
import ipaddress, json, os, sys
port = int(sys.argv[1])
wanted_text = sys.argv[2] if len(sys.argv) > 2 else ""
wanted = ipaddress.ip_address(wanted_text) if wanted_text else None

def decode_ip(hex_addr, is_v6):
    raw = bytes.fromhex(hex_addr)
    if is_v6:
        if len(raw) != 16:
            return None
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        return ipaddress.IPv6Address(raw)
    if len(raw) != 4:
        return None
    return ipaddress.IPv4Address(raw[::-1])

def matches(ip):
    if wanted is None:
        return True
    if isinstance(wanted, ipaddress.IPv4Address):
        loopback = ipaddress.IPv4Address("127.0.0.1")
        if wanted.is_unspecified:
            if isinstance(ip, ipaddress.IPv4Address):
                return ip == wanted or ip == loopback
            mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
            return mapped is not None and (mapped == wanted or mapped == loopback)
        if isinstance(ip, ipaddress.IPv4Address):
            return ip == wanted
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped == wanted
        return False
    if isinstance(wanted, ipaddress.IPv6Address):
        loopback = ipaddress.IPv6Address("::1")
        if wanted.is_unspecified:
            if isinstance(ip, ipaddress.IPv6Address):
                return ip == wanted or ip == loopback
            mapped = wanted.ipv4_mapped
            if mapped is not None and isinstance(ip, ipaddress.IPv4Address):
                return ip == mapped or ip == ipaddress.IPv4Address("127.0.0.1")
            return False
        if isinstance(ip, ipaddress.IPv6Address):
            if ip == wanted:
                return True
            if wanted.ipv4_mapped is not None and ip == wanted.ipv4_mapped:
                return True
            return False
        if wanted.ipv4_mapped is not None and isinstance(ip, ipaddress.IPv4Address):
            return ip == wanted.ipv4_mapped
        return False
    return False

inodes = set()
port_hex = "%04X" % port
for name, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
    try:
        with open(name, "r", encoding="utf-8") as handle:
            next(handle, None)
            for line in handle:
                fields = line.split()
                if len(fields) < 10:
                    continue
                try:
                    local = fields[1]
                    state = fields[3]
                    inode = fields[9]
                except IndexError:
                    continue
                if state != "0A":
                    continue
                addr_hex, sep, port_hex_local = local.rpartition(":")
                if not sep or port_hex_local.upper() != port_hex:
                    continue
                ip = decode_ip(addr_hex, is_v6)
                if ip is None or not matches(ip):
                    continue
                inodes.add(inode)
    except OSError:
        continue
pids = []
if inodes:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        fd_dir = "/proc/%s/fd" % entry
        try:
            for fd in os.listdir(fd_dir):
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]"):
                    if target[8:-1] in inodes:
                        pids.append(int(entry))
                        break
        except OSError:
            continue
print(json.dumps({"pids": sorted(set(pids))}))
`;

function windowsQuery(script, env = {}) {
  const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(`$ErrorActionPreference='Stop'; ${script}`, "utf16le").toString("base64")], {
    env: { ...process.env, ...env }, encoding: "utf8", timeout: 15000,
  });
  if (result.status !== 0) throw new Error("Windows service or listener state could not be verified");
  return JSON.parse(result.stdout.trim());
}

function cliEnvironment(runtime) {
  return H.WINDOWS ? { ...process.env, USERNAME: runtime } : { ...process.env, XDG_RUNTIME_DIR: runtime };
}

function launchTransient(program, home, runtime) {
  return require("./upgrade_windows.js").windowsPlatform().startTransient(path.join(program, "bin", "nexcabd.exe"), home, runtime);
}

function listenerPids(port, host) {
  if (H.WINDOWS) return require("./upgrade_windows.js").windowsPlatform().listenerPids(port, host);
  const args = ["-c", PY_LISTENER_PIDS, String(port)];
  if (host !== undefined && host !== null && host !== "") args.push(String(host));
  const result = spawnSync("python3", args, {
    encoding: "utf8",
    timeout: 15000,
  });
  if (result.status !== 0) return [];
  try {
    return JSON.parse(result.stdout || "{}").pids || [];
  } catch {
    return [];
  }
}

function pidRelatedTo(pid, ancestor) {
  if (H.WINDOWS) return pid === ancestor;
  if (!ancestor || !pid) return false;
  let current = pid;
  const seen = new Set();
  for (let depth = 0; depth < 64; depth += 1) {
    if (!current || current <= 0 || seen.has(current)) return false;
    if (current === ancestor) return true;
    seen.add(current);
    try {
      const stat = fs.readFileSync(`/proc/${current}/stat`, "utf8");
      const after = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      current = Number.parseInt(after[1], 10);
    } catch {
      return false;
    }
  }
  return false;
}

// --- verification ------------------------------------------------------------------


function parseStatusOutput(stdout) {
  const fields = {};
  for (const line of stdout.split("\n")) {
    const match = /^(software_version|node_id|schema_version):\s*(.*)$/.exec(line.trim());
    if (match) fields[match[1]] = match[2];
  }
  return fields;
}

// The unit sets Environment=XDG_RUNTIME_DIR=%t; for a systemd user instance
// %t is the user manager's runtime directory. Read it back from the user
// manager (authoritative) and fall back to the conventional /run/user/<uid>.
function resolveUserRuntimeDir() {
  if (H.hasCommand("systemctl")) {
    const env = spawnSync("systemctl", ["--user", "show-environment"], { encoding: "utf8", timeout: 10000 });
    if (env.status === 0) {
      const match = /^XDG_RUNTIME_DIR=(.*)$/m.exec(env.stdout || "");
      if (match && match[1].trim()) return match[1].trim();
    }
  }
  const uidResult = spawnSync("id", ["-u"], { encoding: "utf8", timeout: 10000 });
  const uid = (uidResult.stdout || "").trim();
  if (/^\d+$/.test(uid)) {
    const candidate = path.join("/run", "user", uid);
    if (fs.existsSync(candidate)) return candidate;
  }
  return process.env.XDG_RUNTIME_DIR || "";
}

// Poll the installed CLI until it reports a ready status. `liveness` is an
// optional synchronous callback probed after each failed attempt: the wait
// runs with the event loop blocked, so a child's "exit" event cannot be
// relied on here; the callback (e.g. processExited on the spawned handle) is
// the synchronous signal that the awaited process is observably gone, and
// the wait then aborts instead of burning the full timeout. Returns the
// parsed status, or null when the timeout expires or the process is gone.
function waitForReady(programDir, runtimeDir, timeoutMs, liveness, pinned = null) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    if (pinned) {
      if (pinned.exited()) return null;
      if (require("./upgrade_windows.js").windowsPlatform().pipePid(runtimeDir) !== pinned.pid) {
        syncWait(50);
        continue;
      }
    }
    last = spawnSync(path.join(programDir, "bin", H.WINDOWS ? "nexcab.exe" : "nexcab"), ["status"], {
      encoding: "utf8",
      env: cliEnvironment(runtimeDir),
      timeout: 10000,
    });
    if (last.status === 0 && (!pinned || (!pinned.exited() &&
        require("./upgrade_windows.js").windowsPlatform().pipePid(runtimeDir) === pinned.pid))) {
      return parseStatusOutput(last.stdout || "");
    }
    if (liveness && liveness()) return null;
  }
  return null;
}

// Synchronous liveness probe for a spawned verification daemon. The child's
// "exit" event needs the event loop, which stays blocked while the
// verification waits run, so the process is probed directly: a pid with no
// such process (ESRCH) or a Linux zombie state counts as exited; anything
// else (including a pid that still answers signal 0) counts as alive.
function processExited(child) {
  if (H.WINDOWS && child) return child.exited();
  if (!child || !child.pid) return true;
  if (child.exitCode !== null || child.signalCode !== null) return true;
  try {
    process.kill(child.pid, 0);
  } catch {
    return true; // No such process.
  }
  try {
    const stat = fs.readFileSync(`/proc/${child.pid}/stat`, "utf8");
    const state = stat.slice(stat.lastIndexOf(")") + 2).charAt(0);
    if (state === "Z") return true; // Zombie: exited, awaiting reaping.
  } catch {
    // No /proc: a pid that still answers signal 0 is treated as alive.
  }
  return false;
}

// Stop the transient verification daemon and CONFIRM it is really gone:
// the home instance lock must be observably free AND the child process must
// be observably exited. While the daemon runs it holds the home instance
// lock; releasing it is the synchronous, event-loop-free completion signal.
// An "unavailable" lock probe (flock missing) is never a confirmation, and
// a pid that still answers signal 0 is never "exited" (an unreaped zombie
// counts as exited via its /proc state). Returns { confirmed, detail }.
function stopTransientDaemon(child, ctx, timeoutMs) {
  if (H.WINDOWS && child) {
    const stop = child.stop(timeoutMs ?? 15000);
    const confirmed = stop.confirmed && H.probeInstanceLock(ctx.lockPath) === "free";
    return { confirmed, code: stop.code, detail: confirmed ? null : "Windows verification daemon stop is not confirmed" };
  }
  const termWait = timeoutMs === undefined ? 15000 : timeoutMs;
  const killWait = timeoutMs === undefined ? 5000 : Math.max(1000, Math.floor(timeoutMs / 3));
  const waitLockFree = (budgetMs) => {
    const deadline = Date.now() + budgetMs;
    while (Date.now() < deadline) {
      if (H.probeInstanceLock(ctx.lockPath) === "free") return true;
      syncWait(100);
    }
    return H.probeInstanceLock(ctx.lockPath) === "free";
  };
  if (!child) {
    const lockState = H.probeInstanceLock(ctx.lockPath);
    return lockState === "free"
      ? { confirmed: true, detail: null }
      : { confirmed: false, detail: `no daemon was spawned but the instance lock state is ${lockState}` };
  }
  try {
    child.kill("SIGTERM");
  } catch {
    // The child may already be gone.
  }
  if (!waitLockFree(termWait) || !processExited(child)) {
    try {
      child.kill("SIGKILL");
    } catch {
      // The child may already be gone.
    }
    waitLockFree(killWait);
  }
  // Small grace for process teardown after lock release.
  syncWait(200);
  const exited = processExited(child);
  const lockState = H.probeInstanceLock(ctx.lockPath);
  if (exited && lockState === "free") return { confirmed: true, detail: null };
  return {
    confirmed: false,
    detail: `the verification daemon did not stop cleanly (process exited: ${exited ? "yes" : "no"}; instance lock: ${lockState})`,
  };
}

// Stop the systemd user service and CONFIRM it is really stopped: the stop
// command exits 0, the unit is observably no longer running (is-active is
// readable and not a running/transitional state), and the home instance lock
// is observably free. An unreadable unit state and an "unavailable" lock
// probe are never confirmations; the wait is bounded by STOP_TIMEOUT_MS
// (timeoutMs overrides the budget only for tests; production never passes it).
// Returns { confirmed, detail }.
function stopUserService(ctx, timeoutMs) {
  if (H.WINDOWS) {
    try {
      const state = windowsService(ctx);
      if (state.ownership !== "owned") return { confirmed: false, detail: "Windows service ownership cannot be proven" };
      if (state.active !== "inactive") require("./upgrade_windows.js").windowsPlatform().control("stop", (current) => windowsService(ctx, current).ownership === "owned");
      const deadline = Date.now() + (timeoutMs ?? H.STOP_TIMEOUT_MS);
      do {
        const current = windowsService(ctx);
        if (current.ownership !== "owned") break;
        if (current.active === "inactive" && H.probeInstanceLock(ctx.lockPath) === "free") return { confirmed: true };
        syncWait(200);
      } while (Date.now() < deadline);
      return { confirmed: false, detail: "Windows service stop or instance lock release cannot be confirmed" };
    } catch (error) {
      return { confirmed: false, detail: error.message };
    }
  }
  const ownership = unitControllable(ctx);
  if (!ownership.owned) {
    return { confirmed: false, detail: ownership.detail };
  }
  const budget = timeoutMs === undefined ? H.STOP_TIMEOUT_MS : timeoutMs;
  const stopResult = spawnSync("systemctl", ["--user", "stop", "nexcab.service"], { encoding: "utf8", timeout: 60000 });
  if (stopResult.status !== 0) {
    const detail = (stopResult.stderr || stopResult.stdout || "").trim().slice(0, 200);
    return {
      confirmed: false,
      detail: `systemctl --user stop nexcab.service exited ${stopResult.status}${detail ? `: ${detail}` : ""}`,
    };
  }
  const deadline = Date.now() + budget;
  let lastActive = "";
  let lastLock = "unknown";
  while (Date.now() < deadline) {
    const active = spawnSync("systemctl", ["--user", "is-active", "nexcab.service"], { encoding: "utf8", timeout: 10000 });
    lastActive = active.error ? "" : (active.stdout || "").trim();
    lastLock = H.probeInstanceLock(ctx.lockPath);
    const notRunning = [0, 3].includes(active.status) && ["inactive", "failed"].includes(lastActive);
    if (notRunning && lastLock === "free") return { confirmed: true, detail: null };
    syncWait(200);
  }
  return {
    confirmed: false,
    detail: `the service was not confirmed stopped within ${Math.round(budget / 1000)}s (is-active: ${lastActive || "unknown"}; instance lock: ${lastLock})`,
  };
}

// Shared post-start verification for both the systemd service path and the
// transient daemon path: status identity/version/schema (all mandatory),
// management service-list reachability and gateway TCP listen check. The
// configured gateway address is parsed exactly like the daemon (default
// 127.0.0.1:5080 is never skipped, IPv4 and IPv6 numeric bind addresses are
// probed on their configured host with wildcard mapped to loopback) and the
// listening socket must be owned by the daemon process just started, so an
// unrelated listener on the same port cannot pass verification.
function verifyRunningChecks(ctx, runtimeDir, status, preflight, expectedSchema, options = {}) {
  checkVerifiedStatus(status, preflight, expectedSchema);
  function checkWindowsBinding() {
    if (H.WINDOWS && (!options.process || options.process.exited() ||
        require("./upgrade_windows.js").windowsPlatform().pipePid(runtimeDir) !== options.expectedPid)) {
      fail(EXIT_BLOCKED, "the administration pipe is not owned by the live verified Windows daemon");
    }
  }
  checkWindowsBinding();
  const serviceList = spawnSync(path.join(ctx.programDir, "bin", H.WINDOWS ? "nexcab.exe" : "nexcab"), ["service", "list"], {
    encoding: "utf8",
    env: cliEnvironment(runtimeDir),
    timeout: 10000,
  });
  if (serviceList.status !== 0) {
    fail(EXIT_BLOCKED, `the service list is not reachable after the switch: ${(serviceList.stderr || "").trim().slice(0, 200)}`);
  }
  // Resolve the gateway from the post-switch installed config (or the
  // restored config passed by the restore path), never from the pre-switch
  // preflight snapshot: a migration or config transform may move the gateway
  // address/port. The default 127.0.0.1:5080 is probed like any explicit
  // address; an ephemeral port 0 or an unparseable/missing config is a
  // configuration failure, never a skipped check.
  let config = options.config || null;
  if (!config) {
    if (!ctx.configPath || !fs.existsSync(ctx.configPath) || fs.lstatSync(ctx.configPath).isSymbolicLink()) {
      fail(EXIT_BLOCKED, `the post-switch config is missing (${ctx.configPath || "unknown"}); the gateway address cannot be verified`);
    }
    try {
      config = H.configParse(ctx.configPath);
    } catch (error) {
      fail(EXIT_BLOCKED, `the post-switch config cannot be parsed: ${error.message}`);
    }
  }
  const gateway = parseGatewayAddress(config);
  if (!gateway.ok) {
    fail(EXIT_BLOCKED, `the configured gateway address is invalid: ${gateway.detail}`);
  }
  if (gateway.port === 0) {
    fail(EXIT_BLOCKED, "gateway configuration error: the configured gateway port is 0 (ephemeral) and cannot be verified; configure a fixed daemon.gateway port");
  }
  if (!tcpProbe(gateway.probeHost, gateway.port, 3000)) {
    fail(EXIT_BLOCKED, `the gateway port ${gateway.port} on ${gateway.probeHost} is not listening after the switch`);
  }
  const expectedPid = Number.isInteger(options.expectedPid) && options.expectedPid > 0 ? options.expectedPid : 0;
  if (expectedPid > 0) {
    const pids = listenerPids(gateway.port, gateway.host);
    if (!pids.some((pid) => pidRelatedTo(pid, expectedPid))) {
      fail(
        EXIT_BLOCKED,
        `the gateway port ${gateway.port} on ${gateway.host} is listened on by an unrelated process or only on a different local address (matching listener pids: ${pids.join(",") || "none"}; expected daemon pid ${expectedPid})`,
      );
    }
  } else {
    fail(
      EXIT_BLOCKED,
      `the gateway port ${gateway.port} listener cannot be attributed to the started daemon (no daemon pid available)`,
    );
  }
  checkWindowsBinding();
}

// TCP connect probe (synchronous via python3 stdlib) for the gateway listen
// check during verification.
function tcpProbe(host, port, timeoutMs) {
  const result = spawnSync(
    H.PYTHON,
    [
      "-c",
      `import socket, sys
host = sys.argv[1]
family = socket.AF_INET6 if ":" in host else socket.AF_INET
sock = socket.socket(family, socket.SOCK_STREAM)
sock.settimeout(float(sys.argv[2]))
try:
    sock.connect((host, int(sys.argv[3])))
    print("ok")
except OSError:
    print("fail")
finally:
    sock.close()`,
      host,
      String(timeoutMs / 1000),
      String(port),
    ],
    { encoding: "utf8", timeout: timeoutMs + 5000 },
  );
  return result.stdout?.trim() === "ok";
}

function checkVerifiedStatus(status, preflight, expectedSchema) {
  const version = String(status.software_version || "");
  if (!version || H.compareVersions(version, preflight.targetVersion) !== 0) {
    fail(EXIT_BLOCKED, `the running software version ${version || "(missing)"} does not match the target ${preflight.targetVersion}`);
  }
  const nodeId = String(status.node_id || "").trim();
  if (!nodeId) {
    fail(EXIT_BLOCKED, "the running instance did not report a node id; identity cannot be verified");
  }
  if (nodeId !== preflight.nodeId) {
    fail(EXIT_BLOCKED, `the running node id ${nodeId} does not match the pre-upgrade identity ${preflight.nodeId}`);
  }
  const schemaText = status.schema_version === undefined || status.schema_version === null ? "" : String(status.schema_version).trim();
  if (!schemaText) {
    fail(EXIT_BLOCKED, "the running instance did not report a schema version; schema cannot be verified");
  }
  if (Number(schemaText) !== expectedSchema) {
    fail(EXIT_BLOCKED, `the running schema version ${schemaText} does not match the expected ${expectedSchema}`);
  }
}

module.exports = {
  launchTransient,
  isManaged,
  windowsService,
  windowsQuery,
  unitState,
  unitControllable,
  parseGatewayAddress,
  portFree,
  gatewayPortFree,
  listenerPids,
  resolveUserRuntimeDir,
  waitForReady,
  processExited,
  stopTransientDaemon,
  stopUserService,
  verifyRunningChecks,
};
