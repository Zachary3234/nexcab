#!/usr/bin/env node
// Offline, explicit, recoverable NexCab upgrade tool for Linux and Windows.
// Run the extracted target package's upgrade entry with --help for usage.
//
// Design boundaries:
// - The external archive digest (--expected-sha256) is mandatory for an
//   upgrade: the target package is replaced from a trusted channel only.
//   The in-package SHA256SUMS/manifest verification is the second layer.
// - Supported paths only: same-version same-format replacement, or a
//   successor declared by the target package's own manifest `upgrade`
//   section (from_versions + schema from/to). Downgrades, unknown sources,
//   unknown schema versions and same-version-different-content are rejected.
// - SQLite copies use the python3 stdlib online backup API.
//   Copying an active database file is never done; sidecars and WAL headers
//   are rejected. python3 (>= 3.11, stdlib sqlite3/tomllib) is the runtime
//   prerequisite for database and config handling.
// - Every persistent step records its intent before the action and its
//   result after it, in an owner-only ledger outside the program directory,
//   written atomically with fsync. Interrupted operations are re-entered
//   with --recover; --status reports intent without a result as unverified.
// - The home instance lock (<home>/data/nexcab.lock, flock) is held for the
//   backup through cutover. Verification runs after releasing that lock;
//   the prefix lock spans the entire operation.
// - There is no automatic rollback state machine. A verification failure
//   after the cutover stops only an attributable service, preserves the new
//   database and the backup, records needs-manual (exit 4) and prints the
//   manual recovery path. --recover resumes only deterministic pre-switch
//   steps or confirms a recorded verified result without restarting.
// - --restore-backup only builds a fresh isolated root with both explicit
//   --restore-prefix and --restore-home targets; it never modifies the
//   current installation or starts a real user service.
// - No secrets, invite tokens, key material or config contents are written
//   to the ledger, logs or JSON output; only digests, versions, paths and
//   node identifiers (public fingerprints) appear.
"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const WINDOWS = process.platform === "win32";
const PYTHON = WINDOWS ? "python.exe" : "python3";

// Exit classes (documented in the deployment guide):
//   0 success (including status, dry-run or no-op recovery), 2 preflight rejection (nothing
//   changed), 3 blocked mid-operation (state recorded; inspect manually),
//   4 needs manual recovery (service stopped only when confirmed, otherwise
//   reported as possibly still running; new database and backup preserved),
//   1 internal error or usage error.
const EXIT_OK = 0;
const EXIT_INTERNAL = 1;
const EXIT_REJECTED = 2;
const EXIT_BLOCKED = 3;
const EXIT_MANUAL = 4;

const TOOL = "upgrade.js";
const STATE_DIR_NAME = "nexcab-upgrade-state";
const STATE_FILE = ".upgrade-state.json";
const UPGRADE_LOCK = ".upgrade-lock";
const UPGRADE_GUARD = ".nexcab-upgrade-incomplete";
const PROGRAM_SUBDIR = "lib/nexcab";
const V1_TABLES = [
  "local_identity",
  "directory_snapshots",
  "peers",
  "relations",
  "invites",
  "enrollment_operations",
  "grant_tombstones",
  "local_directory_publications",
  "remote_directory_watermarks",
  "remote_directory_projections",
  "peer_dial_addresses",
  "tcp_mappings",
];
// Tables whose business content must survive a migration byte-identical
// (no resurrection of invites, no un-revoking, no watermark regression, no
// lost fixed ports).
const PROTECTED_TABLES = V1_TABLES.filter((table) => table !== "local_identity");
const APPLICATION_ID = 0x4e584342; // "NXCB"
const READY_TIMEOUT_MS = 30000;
const STOP_TIMEOUT_MS = 30000;

class UpgradeError extends Error {
  constructor(exitClass, message, detail) {
    super(message);
    this.exitClass = exitClass;
    this.detail = detail || null;
  }
}

function fail(exitClass, message, detail) {
  throw new UpgradeError(exitClass, message, detail);
}

function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function fileSha256(filePath) {
  return sha256(fs.readFileSync(filePath));
}

function spawnRun(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    env: options.env || process.env,
    timeout: options.timeout || 120000,
  });
  if (result.error) {
    fail(EXIT_INTERNAL, `failed to run ${command}: ${result.error.message}`);
  }
  return {
    status: result.status === null ? -1 : result.status,
    stdout: result.stdout || "",
    stderr: result.stderr || "",
  };
}

function pythonRun(script, args = [], options = {}) {
  const result = spawnRun(PYTHON, ["-c", script, ...args], {
    ...options,
    timeout: options.timeout || 300000,
  });
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || "").trim();
    fail(
      options.exitClass || EXIT_INTERNAL,
      `python3 helper failed${detail ? `: ${detail.slice(0, 600)}` : ""}`,
    );
  }
  try {
    return JSON.parse(result.stdout || "{}");
  } catch {
    fail(EXIT_INTERNAL, "python3 helper returned malformed JSON");
  }
}

// --- python3 helpers (stdlib only: sqlite3, tomllib, hashlib) --------------

const PY_DBINFO = `
import json, os, struct, sys
path = sys.argv[1]
out = {"exists": os.path.exists(path)}
if out["exists"]:
    size = os.path.getsize(path)
    out["size"] = size
    if size >= 100:
        with open(path, "rb") as handle:
            header = handle.read(100)
        out["magic_ok"] = header[:16] == b"SQLite format 3\\x00"
        out["write_version"] = header[18]
        out["read_version"] = header[19]
        out["user_version"] = struct.unpack(">i", header[60:64])[0]
        out["application_id"] = struct.unpack(">i", header[68:72])[0] & 0xFFFFFFFF
    for suffix in ("-journal", "-wal", "-shm"):
        out["sidecar" + suffix.replace("-", "_")] = os.path.lexists(path + suffix)
print(json.dumps(out))
`;

// Consistent copy of a quiescent database using the online backup API.
const PY_BACKUP_DB = `
import sqlite3, sys
from pathlib import Path
source, destination = sys.argv[1], sys.argv[2]
src = sqlite3.connect(Path(source).absolute().as_uri() + "?mode=ro", uri=True)
dst = sqlite3.connect(destination)
try:
    src.backup(dst)
    dst.commit()
finally:
    dst.close()
    src.close()
`;

const PY_VERIFY_DB = `
import json, sqlite3, sys
from pathlib import Path
path = sys.argv[1]
conn = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro", uri=True)
try:
    integrity = conn.execute("PRAGMA integrity_check").fetchall()
    foreign = conn.execute("PRAGMA foreign_key_check").fetchall()
    tables = sorted(
        row[0] for row in conn.execute(
            "SELECT name FROM main.sqlite_schema WHERE type = 'table'")
    )
    indexes = sorted(
        row[0] for row in conn.execute(
            "SELECT name FROM main.sqlite_schema WHERE type = 'index'")
    )
    identity = [row[0] for row in conn.execute(
        "SELECT node_id FROM local_identity")] if "local_identity" in tables else None
    print(json.dumps({
        "integrity": [str(row[0]) for row in integrity],
        "foreign_key_violations": len(foreign),
        "tables": tables,
        "indexes": indexes,
        "local_identity": identity,
    }))
finally:
    conn.close()
`;

// Logical content digest of a whole database: every user table serialized
// with typed values, rows sorted, per-table digests folded into one hash.
// Unlike a raw file digest this is stable across SQLite consistent-backup
// copies (page layout/header bytes may differ) while still changing when any
// table content changes, including local_directory_publications.
const PY_DB_CONTENT_DIGEST = `
import hashlib, json, sqlite3, sys
from pathlib import Path
path = sys.argv[1]
conn = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro", uri=True)
try:
    tables = sorted(
        row[0] for row in conn.execute(
            "SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
    )
    overall = hashlib.sha256()
    per = {}
    for table in tables:
        rows = []
        for row in conn.execute("SELECT * FROM \\"" + table.replace("\\"", "\\"\\"") + "\\""):
            rendered = []
            for value in row:
                if isinstance(value, bytes):
                    rendered.append("b:" + value.hex())
                elif value is None:
                    rendered.append("n")
                else:
                    rendered.append(type(value).__name__ + ":" + str(value))
            rows.append(json.dumps(rendered, sort_keys=True, separators=(",", ":")))
        rows.sort()
        digest = hashlib.sha256("\\n".join(rows).encode("utf-8")).hexdigest()
        per[table] = {"rows": len(rows), "sha256": digest}
        overall.update((table + "\\0" + digest + "\\n").encode("utf-8"))
    print(json.dumps({"sha256": overall.hexdigest(), "tables": per}))
finally:
    conn.close()
`;

// List Linux FLOCK holders of a file (from /proc/locks) and whether any
// holder is the expected daemon pid or one of its descendants. Used to prove
// that a held home instance lock belongs to the active managed service rather
// than an unrelated writer.
const PY_LOCK_HOLDERS = `
import json, os, sys
path = sys.argv[1]
ancestor = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else 0
try:
    stats = os.stat(path)
    target_dev = os.major(stats.st_dev), os.minor(stats.st_dev)
    target_inode = stats.st_ino
except OSError:
    print(json.dumps({"supported": True, "pids": [], "related": False}))
    sys.exit(0)
pids = set()
try:
    with open("/proc/locks", "r", encoding="utf-8") as handle:
        for line in handle:
            fields = line.split()
            if len(fields) < 6 or "->" in fields:
                continue
            if fields[1] != "FLOCK":
                continue
            try:
                pid = int(fields[4])
                dev_parts = fields[5].split(":")
                if len(dev_parts) != 3:
                    continue
                major = int(dev_parts[0], 16)
                minor = int(dev_parts[1], 16)
                inode = int(dev_parts[2])
            except ValueError:
                continue
            if inode == target_inode and (major, minor) == target_dev:
                pids.add(pid)
except OSError:
    print(json.dumps({"supported": False, "pids": [], "related": False}))
    sys.exit(0)

def ancestors(pid):
    seen = set()
    current = pid
    for _ in range(64):
        if current <= 0 or current in seen:
            break
        seen.add(current)
        if current == ancestor:
            return True
        try:
            with open("/proc/%d/stat" % current, "r", encoding="utf-8") as handle:
                text = handle.read()
            after = text[text.rfind(")") + 2:].split()
            current = int(after[1])
        except (OSError, ValueError, IndexError):
            break
    return False

related = False
if ancestor > 0:
    related = any(ancestors(pid) for pid in pids)
print(json.dumps({"supported": True, "pids": sorted(pids), "related": related}))
`;

const PY_CONFIG_PARSE = `
import json, sys, tomllib
path = sys.argv[1]
with open(path, "rb") as handle:
    data = tomllib.load(handle)
daemon = data.get("daemon") or {}
print(json.dumps({
    "parsed": True,
    "root_keys": sorted(data.keys()),
    "daemon": {
        key: (value if not isinstance(value, list) else list(value))
        for key, value in daemon.items()
    },
}))
`;

const PY_SPACE = `
import json, shutil, sys
total, used, free = shutil.disk_usage(sys.argv[1] if len(sys.argv) > 1 else ".")
print(json.dumps({"total": total, "free": free}))
`;

function hasCommand(name) {
  const result = spawnSync("sh", ["-c", `command -v "$1"`, "sh", name], {
    encoding: "utf8",
  });
  return result.status === 0;
}

function dbInfo(dbPath) {
  return pythonRun(PY_DBINFO, [dbPath], { exitClass: EXIT_REJECTED });
}

function verifyDb(dbPath) {
  return pythonRun(PY_VERIFY_DB, [dbPath], { exitClass: EXIT_REJECTED });
}

function dbContentDigest(dbPath) {
  return pythonRun(PY_DB_CONTENT_DIGEST, [dbPath], { exitClass: EXIT_REJECTED });
}

function lockHolderInfo(lockPath, ancestorPid) {
  const result = spawnRun("python3", ["-c", PY_LOCK_HOLDERS, lockPath, ancestorPid ? String(ancestorPid) : ""], {
    timeout: 10000,
  });
  if (result.status !== 0) return { supported: false, pids: [], related: false };
  try {
    return JSON.parse(result.stdout || "{}");
  } catch {
    return { supported: false, pids: [], related: false };
  }
}

function configParse(configPath) {
  return pythonRun(PY_CONFIG_PARSE, [configPath], { exitClass: EXIT_REJECTED });
}

function freeBytes(directory) {
  const result = pythonRun(PY_SPACE, [directory]);
  return result.free;
}

// Only the stdlib online backup API; paths are never shell or CLI commands.
function consistentDbBackup(sourceDb, destinationDb) {
  fs.closeSync(fs.openSync(destinationDb, "wx", 0o600));
  pythonRun(PY_BACKUP_DB, [sourceDb, destinationDb], { exitClass: EXIT_BLOCKED });
  return "python3-sqlite3";
}

// --- archive reading and verification (self-contained; no repo imports) ----

function readTarEntries(archivePath) {
  const compressed = fs.readFileSync(archivePath);
  const tar = zlib.gunzipSync(compressed);
  const entries = [];
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const readString = (start, length) =>
      header.subarray(start, start + length).toString("utf8").replace(/\0.*$/s, "");
    const readOctal = (start, length) => {
      const text = readString(start, length).trim();
      return text ? parseInt(text, 8) : 0;
    };
    const name = readString(0, 100);
    const mode = readOctal(100, 8);
    const size = readOctal(124, 12);
    const typeflag = String.fromCharCode(header[156]);
    const dataStart = offset + 512;
    const data = tar.subarray(dataStart, dataStart + size);
    if (data.length !== size) fail(EXIT_REJECTED, `archive is truncated at ${name}`);
    entries.push({ name, mode, typeflag, data: Buffer.from(data) });
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return entries;
}

function safeRelative(name) {
  if (!name || name.startsWith("/") || name.includes("\\") || /^[A-Za-z]:/.test(name)) {
    return false;
  }
  const parts = name.split("/");
  return !parts.includes(".") && !parts.includes("..") && !parts.includes("");
}

// Extract a verified Linux package into a fresh private directory. Returns
// { dir, manifest, files }. Rejects symlinks, unsafe paths, duplicates,
// stray files, missing manifest/SHA256SUMS and any digest mismatch.
function extractVerifiedPackage(archivePath, workDir) {
  if (!fs.existsSync(archivePath) || fs.lstatSync(archivePath).isSymbolicLink()) {
    fail(EXIT_REJECTED, `archive not found or unsafe: ${archivePath}`);
  }
  const dest = path.join(workDir, "package");
  let entries;
  if (WINDOWS) {
    const result = spawnSync(PYTHON, [path.join(__dirname, "upgrade_windows.py"), archivePath, dest], {
      encoding: "utf8", timeout: 120000, maxBuffer: 8 * 1024 * 1024,
    });
    if (result.status !== 0) fail(EXIT_REJECTED, `Windows ZIP extraction failed: ${(result.stderr || result.error?.message || "").trim().slice(-500)}`);
    entries = JSON.parse(result.stdout).map((entry) => ({ ...entry, typeflag: entry.directory ? "5" : "0" }));
  } else {
    entries = readTarEntries(archivePath);
  }
  const archiveModes = new Map(entries.map((entry) => [entry.name, entry.mode]));
  const fileNames = new Set();
  const dirNames = new Set();
  for (const entry of entries) {
    const base = entry.name.endsWith("/") ? entry.name.slice(0, -1) : entry.name;
    if (!safeRelative(base)) fail(EXIT_REJECTED, `archive contains an unsafe path: ${entry.name}`);
    if (entry.typeflag === "2") fail(EXIT_REJECTED, `archive contains a symlink: ${entry.name}`);
    if (entry.typeflag !== "0" && entry.typeflag !== "5") {
      fail(EXIT_REJECTED, `archive contains an unsupported entry type: ${entry.name}`);
    }
    if (entry.typeflag === "5" || entry.name.endsWith("/")) {
      if (dirNames.has(base)) fail(EXIT_REJECTED, `duplicate directory entry: ${entry.name}`);
      dirNames.add(base);
    } else {
      if (fileNames.has(base)) fail(EXIT_REJECTED, `duplicate entry: ${entry.name}`);
      fileNames.add(base);
    }
  }
  if (!WINDOWS) {
    fs.mkdirSync(dest, { recursive: true, mode: 0o700 });
    for (const entry of entries) {
      const target = path.join(dest, entry.name);
      if (entry.typeflag === "5" || entry.name.endsWith("/")) {
        fs.mkdirSync(target, { recursive: true });
        continue;
      }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, entry.data, { mode: entry.mode & 0o7777 });
      fs.chmodSync(target, entry.mode & 0o7777);
    }
  }
  const sumsPath = path.join(dest, "SHA256SUMS");
  const manifestPath = path.join(dest, "manifest.json");
  if (!fs.existsSync(sumsPath)) fail(EXIT_REJECTED, "archive is missing SHA256SUMS");
  if (!fs.existsSync(manifestPath)) fail(EXIT_REJECTED, "archive is missing manifest.json");
  const sums = fs
    .readFileSync(sumsPath, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const listed = new Map();
  for (const line of sums) {
    const space = line.indexOf("  ");
    if (space < 0) fail(EXIT_REJECTED, `malformed SHA256SUMS line: ${line}`);
    if (listed.has(line.slice(space + 2))) fail(EXIT_REJECTED, "duplicate SHA256SUMS entry");
    listed.set(line.slice(space + 2), line.slice(0, space).toLowerCase());
  }
  for (const [relative, expected] of listed) {
    if (!safeRelative(relative)) fail(EXIT_REJECTED, `unsafe path in SHA256SUMS: ${relative}`);
    const target = path.join(dest, relative);
    if (!fs.existsSync(target) || fs.lstatSync(target).isSymbolicLink()) {
      fail(EXIT_REJECTED, `packaged file missing or unsafe: ${relative}`);
    }
    const actual = fileSha256(target);
    if (actual !== expected) fail(EXIT_REJECTED, `digest mismatch for ${relative}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    fail(EXIT_REJECTED, "manifest.json does not list packaged files");
  }
  const listedInManifest = new Set();
  for (const entry of manifest.files) {
    if (!safeRelative(entry.path)) fail(EXIT_REJECTED, `manifest lists an unsafe path: ${entry.path}`);
    if (listedInManifest.has(entry.path)) {
      fail(EXIT_REJECTED, `manifest lists a duplicate path: ${entry.path}`);
    }
    listedInManifest.add(entry.path);
    const target = path.join(dest, entry.path);
    if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
      fail(EXIT_REJECTED, `manifest file missing from archive: ${entry.path}`);
    }
    const data = fs.readFileSync(target);
    if (data.length !== entry.size) fail(EXIT_REJECTED, `manifest size mismatch for ${entry.path}`);
    if (sha256(data) !== entry.sha256) {
      fail(EXIT_REJECTED, `manifest digest mismatch for ${entry.path}`);
    }
    const modeBits = WINDOWS ? archiveModes.get(entry.path) : fs.statSync(target).mode & 0o7777;
    const mode = modeBits?.toString(8).padStart(4, "0");
    if (mode !== entry.mode) {
      fail(EXIT_REJECTED, `manifest mode mismatch for ${entry.path}`);
    }
  }
  for (const name of fileNames) {
    if (name !== "SHA256SUMS" && !listed.has(name)) fail(EXIT_REJECTED, `unlisted archive digest: ${name}`);
    if (listedInManifest.has(name)) continue;
    if (name === "SHA256SUMS" || name === "manifest.json") continue;
    fail(EXIT_REJECTED, `archive contains a file that is not in the manifest: ${name}`);
  }
  for (const dir of dirNames) {
    let expected = false;
    for (const file of fileNames) {
      if (file.startsWith(`${dir}/`)) {
        expected = true;
        break;
      }
    }
    if (!expected) fail(EXIT_REJECTED, `archive contains an unexpected directory entry: ${dir}/`);
  }
  return { dir: dest, manifest, files: manifest.files };
}

// --- install record, service and lock helpers ------------------------------

function parseInstallRecord(recordPath) {
  const text = fs.readFileSync(recordPath, "utf8");
  const record = {};
  if (WINDOWS) {
    for (const line of text.split(/\r?\n/)) {
      if (!line) continue;
      const match = /^NEXCAB_(VERSION|PREFIX_B64|HOME_B64|SERVICE)=(.+)$/.exec(line);
      if (!match || Object.hasOwn(record, match[1])) fail(EXIT_REJECTED, `invalid install record: ${recordPath}`);
      record[match[1]] = match[2];
    }
    if (!/^\d+\.\d+\.\d+$/.test(record.VERSION) ||
        !["none", "NexCabDaemon"].includes(record.SERVICE) || Object.keys(record).length !== 4) {
      fail(EXIT_REJECTED, `invalid Windows install record: ${recordPath}`);
    }
    for (const key of ["PREFIX", "HOME"]) {
      const encoded = record[`${key}_B64`];
      const data = Buffer.from(encoded || "", "base64");
      const decoded = data.toString("utf8");
      if (data.toString("base64") !== encoded || !Buffer.from(decoded).equals(data) ||
          !/^[A-Za-z]:\\/.test(decoded) || /[\x00-\x1f]/.test(decoded)) {
        fail(EXIT_REJECTED, `invalid Windows ${key} install record: ${recordPath}`);
      }
      record[key] = decoded;
    }
    return record;
  }
  for (const line of text.split("\n")) {
    const match = /^NEXCAB_([A-Z]+)='(.*)'$/.exec(line);
    if (!line) continue;
    if (!match || match[2].includes("'") || Object.hasOwn(record, match[1])) fail(EXIT_REJECTED, `invalid install record: ${recordPath}`);
    record[match[1]] = match[2];
  }
  if (!/^\d+\.\d+\.\d+$/.test(record.VERSION) || !record.PREFIX || !record.HOME || record.UNIT !== "nexcab.service" || Object.keys(record).length !== 4) {
    fail(EXIT_REJECTED, `install record is incomplete: ${recordPath}`);
  }
  return record;
}

function installRecordText(prefix, home, version, service = "none") {
  if (WINDOWS) {
    const encode = (value) => Buffer.from(value, "utf8").toString("base64");
    return `NEXCAB_VERSION=${version}\nNEXCAB_PREFIX_B64=${encode(prefix)}\nNEXCAB_HOME_B64=${encode(home)}\nNEXCAB_SERVICE=${service}\n`;
  }
  return `NEXCAB_VERSION='${version}'\nNEXCAB_PREFIX='${prefix}'\nNEXCAB_HOME='${home}'\nNEXCAB_UNIT='nexcab.service'\n`;
}

function unitOwnership(unitPath, programDir, home) {
  // Mirrors nexcab-service.sh: regular file, installer marker, ExecStart
  // naming this program directory's nexcabd. Never follows a symlink.
  if (fs.lstatSync(unitPath, { throwIfNoEntry: false }) === undefined) {
    return { state: "absent" };
  }
  const stats = fs.lstatSync(unitPath);
  if (stats.isSymbolicLink()) return { state: "symlink" };
  if (!stats.isFile()) return { state: "foreign" };
  const content = fs.readFileSync(unitPath, "utf8");
  const commands = content.split("\n").filter((line) => line.startsWith("ExecStart="));
  if (!/^# Managed by the nexcab installer/m.test(content) || commands.length !== 1 ||
      commands[0] !== `ExecStart="${programDir}/bin/nexcabd" --home "${home}"`) return { state: "foreign" };
  return { state: "owned" };
}

function systemctlAvailable() {
  if (!hasCommand("systemctl")) return false;
  const result = spawnRun("systemctl", ["--user", "is-system-running"]);
  return result.status === 0;
}

function systemctlState(unit) {
  if (!systemctlAvailable()) return { enabled: "unknown", active: "unknown" };
  const enabled = spawnRun("systemctl", ["--user", "is-enabled", unit]);
  const active = spawnRun("systemctl", ["--user", "is-active", unit]);
  return {
    enabled: enabled.status === 0 ? enabled.stdout.trim() : "unknown",
    active: [0, 3].includes(active.status) ? active.stdout.trim() : "unknown",
  };
}

function systemctlMainPid(unit) {
  if (!hasCommand("systemctl")) return 0;
  const result = spawnRun("systemctl", ["--user", "show", "-p", "MainPID", "--value", unit], { timeout: 10000 });
  if (result.status !== 0) return 0;
  const value = Number.parseInt((result.stdout || "").trim(), 10);
  return Number.isInteger(value) && value > 0 ? value : 0;
}

// Probe the home instance lock without taking it. Returns "free", "held" or
// "unavailable" (flock CLI missing; the upgrade tool treats unavailable as a
// hard failure, see preflight and acquireInstanceLock).
function probeInstanceLock(lockPath) {
  // A missing lock file means no holder exists: never let the flock probe
  // create a lock file on read-only status/recover paths.
  if (!lockPath) return "unavailable";
  const stat = fs.lstatSync(lockPath, { throwIfNoEntry: false });
  if (!stat) return WINDOWS ? "unavailable" : "free";
  if (!stat.isFile() || stat.nlink !== 1) return "unavailable";
  if (WINDOWS) {
    try {
      require("./upgrade_windows.js").windowsPlatform().acquire(lockPath)();
      return "free";
    } catch (error) {
      return [32, 33].includes(error.win32) ? "held" : "unavailable";
    }
  }
  if (!hasCommand("flock")) return "unavailable";
  const result = spawnRun("flock", ["-xn", lockPath, "true"], { timeout: 10000 });
  if (result.status === 0) return "free";
  return result.status === 1 ? "held" : "unavailable";
}

// flock(2) belongs to the open file description. The child locks the
// inherited fd; the parent keeps it until close, including across child exit.
function acquireFlock(lockPath, options = {}) {
  if (WINDOWS) {
    try {
      return require("./upgrade_windows.js").windowsPlatform().acquire(lockPath, {
        prefix: options.prefix === true,
        create: options.prefix === true,
      });
    } catch (error) {
      if ([32, 33].includes(error.win32)) {
        fail(options.busyExitClass || EXIT_BLOCKED, options.busyMessage || error.message);
      }
      fail(EXIT_REJECTED, error.message);
    }
  }
  let fd;
  try {
    fd = fs.openSync(lockPath, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK, 0o600);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) fail(EXIT_REJECTED, `unsafe lock file: ${lockPath}`);
    const result = spawnSync("flock", ["-n", "3"], { stdio: ["ignore", "ignore", "ignore", fd] });
    if (result.status === 1) fail(options.busyExitClass || EXIT_BLOCKED, options.busyMessage || `lock busy: ${lockPath}`);
    if (result.status !== 0) fail(EXIT_BLOCKED, `flock unavailable for ${lockPath}`);
    return fd;
  } catch (error) {
    if (fd !== undefined) fs.closeSync(fd);
    if (error instanceof UpgradeError) throw error;
    fail(EXIT_REJECTED, `cannot open lock ${lockPath}: ${error.message}`);
  }
}

function releaseFlock(fd) {
  if (fd == null) return;
  if (WINDOWS) fd();
  else fs.closeSync(fd);
}

function versionParts(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:\+[0-9A-Za-z.-]+)?$/.exec(String(version || ""));
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function compareVersions(left, right) {
  const a = versionParts(left);
  const b = versionParts(right);
  if (!a || !b) return null;
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] < b[index] ? -1 : 1;
  }
  return 0;
}

// --- ledger -----------------------------------------------------------------

function publishRename(source, destination, replace = false) {
  if (WINDOWS) return require("./upgrade_windows.js").windowsPlatform().rename(source, destination, replace);
  return fs.renameSync(source, destination);
}

function atomicWriteJson(filePath, value, { exclusive = false } = {}) {
  const directory = path.dirname(filePath);
  const temp = path.join(directory, `.${path.basename(filePath)}.${crypto.randomUUID()}.tmp`);
  const data = Buffer.from(JSON.stringify(value, null, 2) + "\n", "utf8");
  const fd = fs.openSync(temp, "wx", 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(temp, 0o600);
  if (WINDOWS) {
    publishRename(temp, filePath, !exclusive);
    return;
  }
  if (exclusive) {
    fs.linkSync(temp, filePath);
    fs.unlinkSync(temp);
  } else fs.renameSync(temp, filePath);
  const dirFd = fs.openSync(directory, "r");
  try {
    fs.fsyncSync(dirFd);
  } finally {
    fs.closeSync(dirFd);
  }
}

const STEP_NAMES = [
  "preflight",
  "stopped",
  "backed-up",
  "prepared",
  "migrated",
  "switched",
  "verified",
  "completed",
];

// --- main operation ---------------------------------------------------------

function makeOpId() {
  return `${Date.now().toString(36)}-${process.pid.toString(36)}-${crypto
    .randomBytes(3)
    .toString("hex")}`;
}

function main() {
  const argv = process.argv.slice(2);
  const options = {
    archive: null,
    expectedSha256: null,
    prefix: null,
    home: null,
    backupDir: null,
    service: null,
    dryRun: false,
    json: false,
    status: false,
    recover: false,
    restoreBackup: null,
    restorePrefix: null,
    restoreHome: null,
  };
  // Value flags consume one argument; boolean flags carry the assigned value.
  const valueFlags = [
    ["--archive", "archive"],
    ["--expected-sha256", "expectedSha256"],
    ["--prefix", "prefix"],
    ["--home", "home"],
    ["--backup-dir", "backupDir"],
    ["--restore-backup", "restoreBackup"],
    ["--restore-prefix", "restorePrefix"],
    ["--restore-home", "restoreHome"],
  ];
  const booleanFlags = [
    ["--service", "service", true],
    ["--no-service", "service", false],
    ["--dry-run", "dryRun", true],
    ["--json", "json", true],
    ["--status", "status", true],
    ["--recover", "recover", true],
  ];
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const equals = argument.indexOf("=");
    const name = equals >= 0 ? argument.slice(0, equals) : argument;
    const inlineValue = equals >= 0 ? argument.slice(equals + 1) : null;
    const valueFlag = valueFlags.find((entry) => entry[0] === name);
    if (valueFlag) {
      let value;
      if (inlineValue !== null) {
        value = inlineValue;
      } else {
        if (index + 1 >= argv.length || argv[index + 1].startsWith("--")) {
          fail(EXIT_REJECTED, `${name} requires a value`);
        }
        value = argv[index + 1];
        index += 1;
      }
      if (value === "") {
        fail(EXIT_REJECTED, `${name} requires a non-empty value`);
      }
      options[valueFlag[1]] = value;
      continue;
    }
    const booleanFlag = booleanFlags.find((entry) => entry[0] === name);
    if (booleanFlag) {
      if (inlineValue !== null) {
        fail(EXIT_INTERNAL, `${name} does not take a value`);
      }
      options[booleanFlag[1]] = booleanFlag[2];
      continue;
    }
    if (name === "--help" || name === "-h") {
      const entry = WINDOWS ? "& .\\upgrade.ps1" : "./upgrade.sh";
      const archive = WINDOWS ? "B.zip" : "B.tar.gz";
      const source = "[--prefix <dir>] [--home <dir>]";
      console.log(
        `Usage: ${entry} --archive <${archive}> --expected-sha256 <hex> ` +
          `${source} [--backup-dir <dir>] [--service|--no-service] [--dry-run] [--json]\n` +
          `       ${entry} --status ${source} [--json]\n` +
          `       ${entry} --recover ${source} [--json]\n` +
          `       ${entry} --restore-backup <dir> ${source} --restore-prefix <new-prefix> --restore-home <new-home> [--json]\n` +
          "Use the original installation's --prefix (required for custom locations) and optional --home.\n" +
          "Both restore targets must be new, separate directories outside the original installation.",
      );
      process.exit(EXIT_OK);
    }
    fail(EXIT_INTERNAL, `unknown argument: ${argument}`);
  }

  if ([options.status, options.recover, options.restoreBackup].filter(Boolean).length > 1 ||
      (!options.restoreBackup && (options.restorePrefix || options.restoreHome)) ||
      ((options.status || options.recover || options.restoreBackup) &&
       (options.archive || options.expectedSha256 || options.backupDir || options.dryRun))) {
    fail(EXIT_REJECTED, "conflicting operation arguments; --restore-prefix and --restore-home require --restore-backup");
  }
  if (options.status) {
    // Let Node flush the full status report before exiting.
    process.exitCode = runStatus(options);
    return null;
  }
  if (options.recover) {
    return runRecover(options);
  }
  if (options.restoreBackup) {
    return runRestoreBackup(options);
  }
  const exitCode = runUpgrade(options);
  if (
    process.platform === "linux" &&
    options.service === false &&
    !options.dryRun &&
    exitCode === EXIT_OK
  ) {
    // Let Node finish reaping the verification child and flush the upgrade report.
    process.exitCode = exitCode;
    return null;
  }
  return exitCode;
}

// Exports are assigned before the operation module is required: the two
// modules share these helpers through a require cycle that resolves safely
// only in this order.
module.exports = {
  WINDOWS,
  PYTHON,
  EXIT_OK,
  EXIT_INTERNAL,
  EXIT_REJECTED,
  EXIT_BLOCKED,
  EXIT_MANUAL,
  UpgradeError,
  fail,
  sha256,
  fileSha256,
  pythonRun,
  hasCommand,
  dbInfo,
  verifyDb,
  dbContentDigest,
  lockHolderInfo,
  configParse,
  freeBytes,
  consistentDbBackup,
  extractVerifiedPackage,
  parseInstallRecord,
  installRecordText,
  unitOwnership,
  systemctlAvailable,
  systemctlState,
  systemctlMainPid,
  probeInstanceLock,
  acquireFlock,
  releaseFlock,
  compareVersions,
  atomicWriteJson,
  publishRename,
  STEP_NAMES,
  PROTECTED_TABLES,
  V1_TABLES,
  APPLICATION_ID,
  STATE_DIR_NAME,
  STATE_FILE,
  UPGRADE_LOCK,
  UPGRADE_GUARD,
  PROGRAM_SUBDIR,
  READY_TIMEOUT_MS,
  STOP_TIMEOUT_MS,
  TOOL,
  makeOpId,
};
// The detailed step engine (preflight/stop/backup/prepare/migrate/switch/
// verify/complete, recover, status and restore) lives in the operation
// module; the entry points above delegate to it. The operation module is
// required unconditionally so the require cycle resolves with this module's
// exports already assigned; running main() is guarded so the module can also
// be required as a library (unit tests) without side effects.
const {
  runUpgrade,
  runStatus,
  runRecover,
  runRestoreBackup,
} = require("./upgrade_ops.js");

if (require.main === module) {
  try {
    const exitCode = main();
    if (exitCode !== null) {
      process.exit(exitCode);
    }
  } catch (error) {
    if (error instanceof UpgradeError) {
      if (WINDOWS && process.argv.includes("--json")) {
        console.log(JSON.stringify({ tool: TOOL, message: error.message, detail: error.detail, exit_class: error.exitClass }));
      } else {
        console.error(`${TOOL}: error: ${error.message}`);
        if (error.detail) console.error(`${TOOL}: ${error.detail}`);
      }
      process.exit(error.exitClass);
    }
    throw error;
  }
}
