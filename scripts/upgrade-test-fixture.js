#!/usr/bin/env node
// Shared fixtures and helpers for the split upgrade test domains.
// Run the full suite through scripts/test-upgrade.js (aggregate entry).

"use strict";


const { spawn, spawnSync } = require("node:child_process");

const assert = require("node:assert");

const crypto = require("node:crypto");

const fs = require("node:fs");

const net = require("node:net");

const os = require("node:os");

const path = require("node:path");


const { test } = require("node:test");


const REPO_ROOT = path.resolve(__dirname, "..");

const PACKAGE_JS = path.join(REPO_ROOT, "scripts", "package.js");

// Shared constants/exit classes from the engine itself (the require.main guard
// keeps this side-effect free).
const ENGINE = require("./upgrade.js");

const { PROTECTED_TABLES } = ENGINE;

// The operation module's test-only surface (__test): the verification
// internals are exercised directly by the stop-confirmation unit tests below
// with stubbed systemctl scenes. The exports add no production entry point
// and no behavior switch (see the comment at the export site).
const OPS = require("./upgrade_ops.js");

const { permissionDigest } = require("./upgrade_evidence.js");


const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "nx-"));
// Only observe and clean runtimes owned by this test process.
process.env.TMPDIR = TMP_ROOT;


// --- generic helpers ---------------------------------------------------------

function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}


function fileSha256(filePath) {
  return sha256(fs.readFileSync(filePath));
}


function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd || REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    env: options.env || process.env,
    timeout: options.timeout || 300000,
  });
  if (result.error) {
    throw new Error(`failed to run ${command}: ${result.error.message}`);
  }
  return {
    status: result.status,
    stdout: result.stdout || "",
    stderr: result.stderr || "",
  };
}


function makeTempDir(label) {
  const dir = path.join(TMP_ROOT, label);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}


function findDebugBinaries() {
  const candidates = [];
  if (process.env.CARGO_TARGET_DIR) {
    candidates.push(path.join(process.env.CARGO_TARGET_DIR, "debug"));
  }
  candidates.push(path.join(REPO_ROOT, "target", "debug"));
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "nexcab")) && fs.existsSync(path.join(dir, "nexcabd"))) {
      return dir;
    }
  }
  const build = run("cargo", ["build", "--locked", "--bins"]);
  if (build.status !== 0) {
    throw new Error("no prebuilt nexcab/nexcabd found and debug build failed: " + (build.stderr || "").slice(0, 500));
  }
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "nexcab")) && fs.existsSync(path.join(dir, "nexcabd"))) {
      return dir;
    }
  }
  throw new Error("debug build completed but binaries were not found");
}


const BIN_DIR = findDebugBinaries();


const PACKAGE_CACHE = path.join(TMP_ROOT, ".package-cache");


function buildLinuxPackage(outDir, version, upgradeDescriptorPath) {
  fs.mkdirSync(outDir, { recursive: true });
  const effectiveVersion = version || "0.1.0";
  const archiveName = `nexcab-${effectiveVersion}-linux-x86_64.tar.gz`;
  const cacheKey = sha256(
    JSON.stringify({
      version: effectiveVersion,
      binDir: BIN_DIR,
      descriptor: upgradeDescriptorPath ? fs.readFileSync(upgradeDescriptorPath, "utf8") : null,
    }),
  );
  const cacheDir = path.join(PACKAGE_CACHE, cacheKey);
  const cachedArchive = path.join(cacheDir, archiveName);
  const archive = path.join(outDir, archiveName);
  if (fs.existsSync(cachedArchive)) {
    fs.copyFileSync(cachedArchive, archive);
    return archive;
  }
  const args = [
    PACKAGE_JS,
    "--platform", "linux",
    "--arch", "x86_64",
    "--out", outDir,
    "--bin-dir", BIN_DIR,
    "--skip-build",
  ];
  if (version) args.push("--version", version);
  if (upgradeDescriptorPath) args.push("--upgrade", upgradeDescriptorPath);
  const result = run("node", args);
  if (result.status !== 0) {
    throw new Error(`packaging failed: ${result.stderr}`);
  }
  if (!fs.existsSync(archive)) {
    throw new Error(`archive not produced: ${archive}`);
  }
  fs.mkdirSync(cacheDir, { recursive: true });
  const tempCached = `${cachedArchive}.${process.pid}.tmp`;
  fs.copyFileSync(archive, tempCached);
  fs.renameSync(tempCached, cachedArchive);
  return archive;
}


function extractArchive(archive, destination) {
  fs.mkdirSync(destination, { recursive: true });
  const result = run("tar", ["-xzf", archive, "-C", destination]);
  if (result.status !== 0) {
    throw new Error(`extraction failed: ${result.stderr}`);
  }
  return destination;
}


// Build a successor package B carrying an `upgrade` manifest section and the
// test-only migration driver. Returns the archive path.
function buildSuccessorPackage(work, label, spec) {
  const driverDest = spec.driverDest || "migration/migrate.py";
  const descriptor = {
    upgrade: {
      from_versions: spec.fromVersions,
      schema: { from: spec.schemaFrom, to: spec.schemaTo },
      migration: { driver: driverDest, plan: spec.plan },
    },
    files: [{ src: "tests/upgrade-fixture/migrate.py", dest: driverDest, mode: "0755" }],
  };
  if (spec.version === spec.fromVersions[0] && spec.schemaFrom === spec.schemaTo && !spec.plan.length) {
    delete descriptor.upgrade.migration;
    descriptor.files = [];
  }
  if (spec.transform !== undefined) {
    descriptor.upgrade.config = { transform: spec.transform };
    if (spec.expectRootKeys) descriptor.upgrade.config.expect = { root_keys: spec.expectRootKeys };
  }
  const descriptorPath = path.join(work, `${label}-descriptor.json`);
  fs.writeFileSync(descriptorPath, JSON.stringify(descriptor, null, 2) + "\n", { mode: 0o600 });
  return buildLinuxPackage(path.join(work, `${label}-dist`), spec.version, descriptorPath);
}


// --- scene helpers -----------------------------------------------------------

function prepareHome(home, gatewayPort) {
  fs.mkdirSync(home, { recursive: true });
  fs.chmodSync(home, 0o700);
  const port = Number.isInteger(gatewayPort) && gatewayPort > 0 ? gatewayPort : 5080;
  fs.writeFileSync(
    path.join(home, "config.toml"),
    `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${port}"\n`,
  );
}


// Write a minimal [daemon] TOML config for verification fixtures.
function writeVerificationConfig(configPath, config) {
  const daemon = (config && config.daemon) || {};
  let text = "[daemon]\n";
  for (const [key, value] of Object.entries(daemon)) {
    if (typeof value === "string") text += `${key} = ${JSON.stringify(value)}\n`;
    else if (typeof value === "number" || typeof value === "boolean") text += `${key} = ${value}\n`;
    else if (Array.isArray(value)) text += `${key} = ${JSON.stringify(value)}\n`;
  }
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  fs.writeFileSync(configPath, text, { mode: 0o600 });
}


// Pick a free loopback TCP port for a scene's fixed gateway configuration.
async function freeGatewayPort() {
  const { server, port } = await listenEphemeral();
  await closeServer(server);
  return port;
}


function prepareRuntime(runtimeDir) {
  fs.mkdirSync(runtimeDir, { recursive: true });
  fs.chmodSync(runtimeDir, 0o700);
}


function startDaemon(installDir, home, runtimeDir) {
  const child = spawn(path.join(installDir, "bin", "nexcabd"), ["--home", home], {
    env: { ...process.env, XDG_RUNTIME_DIR: runtimeDir },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.resume();
  child.stderr.resume();
  return child;
}


function runInstalledCli(installDir, runtimeDir, args) {
  return run(path.join(installDir, "bin", "nexcab"), args, {
    env: { ...process.env, XDG_RUNTIME_DIR: runtimeDir },
  });
}


async function waitForStatus(installDir, runtimeDir, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = runInstalledCli(installDir, runtimeDir, ["status"]);
    if (last.status === 0) return last;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return last;
}


async function stopDaemon(child, lockPath) {
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGTERM");
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        resolve(null);
      }, 20000);
      child.once("exit", () => {
        clearTimeout(timer);
        resolve(null);
      });
    });
  }
  // Wait for the instance lock to be observably free so a following upgrade
  // preflight never sees a held lock.
  if (lockPath) {
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      const probe = spawnSync("flock", ["-xn", lockPath, "true"], { timeout: 10000 });
      if (probe.status === 0) return;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}


function install(extractDir, prefix, home, env) {
  return run("bash", [path.join(extractDir, "install.sh"), "--prefix", prefix, "--home", home, "--no-service"], {
    env: { ...process.env, ...env },
  });
}


// Offline business-state snapshot: node id plus a stable per-table digest of
// every protected table (invites, relations, watermarks, tcp mappings, ...).
function dbSnapshot(dbPath) {
  const tables = ["local_identity", ...PROTECTED_TABLES];
  const script = `
import sqlite3, sys, json, hashlib
db = sys.argv[1]
tables = json.loads(sys.argv[2])
conn = sqlite3.connect("file:" + db + "?mode=ro", uri=True)
out = {"node_id": None, "tables": {}}
for name in tables:
    try:
        rows = conn.execute("SELECT * FROM " + name).fetchall()
    except Exception as error:
        out["tables"][name] = {"error": str(error)}
        continue
    rendered = sorted(repr(tuple(row)) for row in rows)
    digest = hashlib.sha256("\\n".join(rendered).encode("utf-8")).hexdigest()
    out["tables"][name] = {"rows": len(rows), "sha256": digest}
    if name == "local_identity" and rows:
        out["node_id"] = rows[0][0]
print(json.dumps(out, sort_keys=True))
`;
  const result = spawnSync("python3", ["-c", script, dbPath, JSON.stringify(tables)], {
    encoding: "utf8",
    timeout: 60000,
  });
  if (result.status !== 0) {
    throw new Error(`dbSnapshot failed: ${(result.stderr || "").slice(0, 400)}`);
  }
  return JSON.parse(result.stdout);
}


function configDigest(configPath) {
  return fileSha256(configPath);
}


// The full installed-scene fixture: install A, run the daemon, create real
// business state (an invite), stop cleanly, and snapshot everything the tests
// assert against. Returns the scene.
async function setupScene(label, aVersion) {
  const work = makeTempDir(label);
  const homeRoot = path.join(work, "home-root");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "data");
  const runtimeDir = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  prepareRuntime(runtimeDir);
  const gatewayPort = await freeGatewayPort();
  prepareHome(home, gatewayPort);

  const aArchive = buildLinuxPackage(path.join(work, "dist-a"), aVersion);
  const aExtract = extractArchive(aArchive, path.join(work, "extract-a"));
  const installed = install(aExtract, prefix, home, { HOME: homeRoot });
  if (installed.status !== 0) {
    throw new Error(`install of A failed: ${installed.stderr}`);
  }
  const installDir = path.join(prefix, "lib", "nexcab");
  const lockPath = path.join(home, "data", "nexcab.lock");

  const daemon = startDaemon(installDir, home, runtimeDir);
  try {
    const status = await waitForStatus(installDir, runtimeDir);
    if (status.status !== 0) {
      throw new Error(`A daemon did not become ready: ${status.stderr}`);
    }
    const invite = runInstalledCli(installDir, runtimeDir, ["invite", "--mode", "mutual", "--ttl", "600"]);
    if (invite.status !== 0) {
      throw new Error(`creating business state failed: ${invite.stderr}`);
    }
    const dbPath = path.join(home, "data", "nexcab.sqlite");
    const configPath = path.join(home, "config.toml");
    const before = {
      nodeId: dbSnapshot(dbPath).node_id,
      tables: dbSnapshot(dbPath).tables,
      config: configDigest(configPath),
    };
    return { work, homeRoot, prefix, home, runtimeDir, installDir, aArchive, aExtract, lockPath, dbPath, configPath, before, gatewayPort };
  } finally {
    await stopDaemon(daemon, lockPath);
  }
}


function runUpgrade(extractB, archivePath, scene, extraArgs = [], envExtra = {}) {
  const digest = fileSha256(archivePath);
  const args = [
    path.join(extractB, "upgrade.sh"),
    "--archive", archivePath,
    "--expected-sha256", digest,
    "--prefix", scene.prefix,
    "--home", scene.home,
    "--no-service",
    "--json",
    ...extraArgs,
  ];
  return run("bash", args, { env: { ...process.env, HOME: scene.homeRoot, ...envExtra } });
}


function parseUpgradeJson(stdout) {
  // The tool prints the JSON report on stdout (upgrade mode) or stderr-free
  // stdout for status/recover; find the first JSON object.
  const start = stdout.indexOf("{");
  if (start < 0) return null;
  try {
    return JSON.parse(stdout.slice(start));
  } catch {
    return null;
  }
}


function readLedger(scene) {
  const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
  if (!fs.existsSync(stateFile)) return null;
  try {
    return JSON.parse(fs.readFileSync(stateFile, "utf8"));
  } catch {
    return null;
  }
}


// Poll a predicate until it holds or the timeout expires (synchronous test
// orchestration helper only; no production hook is involved).
async function waitFor(predicate, timeoutMs, message) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(message || "condition timed out");
}


function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}


function combinedOutput(result) {
  return `${result.stdout || ""}\n${result.stderr || ""}`;
}


function runUpgradeTool(extractB, args, scene, envExtra = {}) {
  return run("bash", [path.join(extractB, "upgrade.sh"), ...args], {
    env: { ...process.env, HOME: scene.homeRoot, ...envExtra },
  });
}


function recoverArgs(scene, { withHome = true } = {}) {
  return withHome
    ? ["--recover", "--prefix", scene.prefix, "--home", scene.home, "--json"]
    : ["--recover", "--prefix", scene.prefix, "--json"];
}


function sampleSceneState(scene) {
  const ledger = readLedger(scene);
  const result = {
    db: fileSha256(scene.dbPath),
    dbSchema: ENGINE.dbInfo(scene.dbPath).user_version,
    config: fileSha256(scene.configPath),
    program: fileSha256(path.join(scene.installDir, "bin", "nexcabd")),
    record: fileSha256(path.join(scene.installDir, ".nexcab-install.env")),
    backup: null,
  };
  if (ledger && ledger.backup_dir) {
    const metadata = path.join(ledger.backup_dir, "metadata.json");
    if (fs.existsSync(metadata)) result.backup = fileSha256(metadata);
    const backupDb = path.join(ledger.backup_dir, "home", "data", "nexcab.sqlite");
    if (fs.existsSync(backupDb)) result.backupDb = fileSha256(backupDb);
  }
  return result;
}


function spawnUpgradeChild(extractB, archivePath, scene, envExtra = {}) {
  const args = [
    path.join(extractB, "upgrade.sh"),
    "--archive", archivePath,
    "--expected-sha256", fileSha256(archivePath),
    "--prefix", scene.prefix,
    "--home", scene.home,
    "--no-service",
    "--json",
  ];
  return spawn("bash", args, {
    env: { ...process.env, HOME: scene.homeRoot, ...envExtra },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
}


function killProcessGroup(child) {
  if (!child) return;
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    // The group may already be gone.
  }
  try {
    child.kill("SIGKILL");
  } catch {
    // The process may already be gone.
  }
}


// Monitor the ledger from the test process and SIGKILL the upgrade subprocess
// as soon as the target checkpoint becomes visible. Test orchestration only:
// the production engine has no pause hooks or fault switches.
async function killWhenLedgerMatches(child, scene, predicate, timeoutMs, message) {
  let exited = false;
  let exitCode = null;
  child.once("exit", (code) => {
    exited = true;
    exitCode = code;
  });
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    let ledger = null;
    try {
      ledger = readLedger(scene);
    } catch {
      ledger = null;
    }
    if (ledger && predicate(ledger)) {
      killProcessGroup(child);
      await new Promise((resolve) => {
        if (exited) resolve(null);
        else child.once("exit", () => resolve(null));
      });
      return true;
    }
    if (exited) {
      throw new Error(`${message || "kill condition never observed"}: process exited first with code ${exitCode}`);
    }
    await delay(2);
  }
  killProcessGroup(child);
  throw new Error(`${message || "kill condition never observed"}: timed out`);
}


function waitChildExit(child, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    const timer = setTimeout(() => reject(new Error("child did not exit in time")), timeoutMs);
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal });
    });
  });
}


function readFileIfExists(filePath) {
  return fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : "";
}


function programLayout(scene, prefix = scene.prefix) {
  const programDir = path.join(prefix, "lib", "nexcab");
  const oldDirs = fs.existsSync(path.dirname(programDir))
    ? fs.readdirSync(path.dirname(programDir)).filter((name) => name.startsWith("nexcab.old-"))
    : [];
  const stages = fs.existsSync(path.dirname(programDir))
    ? fs.readdirSync(path.dirname(programDir)).filter((name) => name.startsWith(".nexcab-upgrade-"))
    : [];
  return { programDir, oldDirs, stages };
}


// Test-only write orchestrator: opens the live database, starts an explicit
// write transaction, inserts one marker row and KEEPS the transaction open
// until the test answers on stdin ("commit" or anything else rolls back).
// While the transaction is open, SQLite holds the pending write in the
// database companion file (-journal in the enforced rollback-journal mode;
// -wal in WAL mode) and the main database file bytes stay untouched. The
// process is driven purely through files/processes by the test; there is no
// corresponding hook in the production tool.
const PY_JOURNAL_WRITER = `
import sqlite3, sys, time
db, marker = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db)
conn.isolation_level = None
deadline = time.time() + 30
while True:
    try:
        conn.execute("BEGIN IMMEDIATE")
        break
    except sqlite3.OperationalError:
        if time.time() > deadline:
            sys.stderr.write("writer: cannot acquire the write lock\\n")
            sys.exit(2)
        time.sleep(0.2)
conn.execute("INSERT INTO fixture_upgrade_marker (id, note) VALUES (999, ?)", (marker,))
sys.stdout.write("txn-open\\n")
sys.stdout.flush()
command = sys.stdin.readline().strip()
if command == "commit":
    conn.execute("COMMIT")
else:
    conn.execute("ROLLBACK")
count = conn.execute("SELECT count(*) FROM fixture_upgrade_marker WHERE id = 999").fetchone()[0]
sys.stdout.write("marker-count %d\\n" % count)
sys.stdout.flush()
conn.close()
`;


function readMarker(dbPath) {
  const result = run("python3", ["-c", `
import sqlite3, sys
conn = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
row = conn.execute("SELECT note FROM fixture_upgrade_marker WHERE id = 999").fetchone()
conn.close()
print(row[0] if row else "")
`, dbPath], { timeout: 60000 });
  if (result.status !== 0) {
    throw new Error(`readMarker failed: ${(result.stderr || "").slice(0, 400)}`);
  }
  return result.stdout.trim();
}


// --- tests -------------------------------------------------------------------

// Each test builds a full installed scene (packages carrying the 23MB/221MB
// debug binaries) under the temp root, which is often a small tmpfs. Every
// scene is removed in a finally block so peak usage stays at roughly one scene
// regardless of how many tests run.
async function withScene(label, aVersion, body) {
  const scene = await setupScene(label, aVersion);
  try {
    await body(scene);
  } finally {
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
}


// A PATH stub systemctl for the fault-matrix unit tests. Every invocation is
// appended to a log file (one line of joined argv per call); the stop/start
// exit codes and the is-active answer are baked into the script so the
// stubbed scene is fully deterministic. show-environment fails (the engine
// falls back to the conventional runtime dir), is-system-running succeeds and
// is-enabled reports disabled. Built from shell builtins only, so it also
// works under a minimal PATH.
function makeSystemctlStub(dir, behavior) {
  fs.mkdirSync(dir, { recursive: true });
  const binDir = path.join(dir, "stub-bin");
  fs.mkdirSync(binDir, { recursive: true });
  const logPath = path.join(dir, "systemctl-calls.log");
  const script = [
    "#!/bin/sh",
    `echo "$*" >> ${JSON.stringify(logPath)}`,
    'case "$*" in',
    `  *"show -p MainPID --value nexcab.service") echo "${behavior.mainPid === undefined ? 0 : behavior.mainPid}"; exit 0 ;;`,
    `  *"stop nexcab.service") exit ${behavior.stop === undefined ? 0 : behavior.stop} ;;`,
    `  *"start nexcab.service") exit ${behavior.start === undefined ? 0 : behavior.start} ;;`,
    `  *"is-active nexcab.service") echo "${behavior.active === undefined ? "inactive" : behavior.active}"; exit 0 ;;`,
    '  *"show-environment") exit 1 ;;',
    '  *"is-system-running") exit 0 ;;',
    '  *"is-enabled nexcab.service") echo disabled; exit 1 ;;',
    "esac",
    "exit 0",
    "",
  ].join("\n");
  fs.writeFileSync(path.join(binDir, "systemctl"), script, { mode: 0o755 });
  return {
    binDir,
    logPath,
    readLog: () => (fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8") : ""),
  };
}


// Write an installer-owned systemd user unit for the given program dir at the
// path the upgrade tool resolves from XDG_CONFIG_HOME/HOME.
function writeOwnedUnit(unitPath, programDir, home) {
  fs.mkdirSync(path.dirname(unitPath), { recursive: true });
  fs.writeFileSync(
    unitPath,
    `# Managed by the nexcab installer; regenerate by re-running install.sh.\n[Service]\nExecStart="${programDir}/bin/nexcabd" --home "${home}"\n`,
    { mode: 0o644 },
  );
  return unitPath;
}


function serviceTestContext(dir) {
  const programDir = path.join(dir, "program");
  const unitPath = writeOwnedUnit(path.join(dir, "unit", "nexcab.service"), programDir, dir);
  return { home: dir, lockPath: path.join(dir, "instance.lock"), unitPath, programDir };
}


// Hold the home instance lock with a foreign flock holder, simulating a
// still-running instance. flock's command child inherits the lock fd and
// flock does not forward signals, so release must kill the whole holder
// process group (the holder is spawned detached, i.e. as its own group
// leader). Returns the holder process.
function holdInstanceLock(lockPath) {
  const holder = spawn("flock", ["-x", lockPath, "-c", "sleep 60"], { stdio: "ignore", detached: true });
  holder.unref();
  return holder;
}


function killHolder(holder) {
  if (!holder) return;
  try {
    process.kill(-holder.pid, "SIGKILL"); // the whole holder process group
  } catch {
    // The group may already be gone.
  }
  try {
    holder.kill("SIGKILL");
  } catch {
    // The process may already be gone.
  }
}


// Shared verification scene for managed and transient daemon tests.
function makeVerifyFixture(label) {
  const dir = makeTempDir(label);
  const dataDir = path.join(dir, "data");
  const stateDir = path.join(dir, "state");
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const opid = `test-${label}`;
  const dbPath = path.join(dataDir, "nexcab.sqlite");
  fs.writeFileSync(dbPath, Buffer.from("fixture-live-database"), { mode: 0o600 });
  const oldDbPath = path.join(dataDir, `.nexcab-upgrade-${opid}.pre.sqlite`);
  fs.writeFileSync(oldDbPath, Buffer.from("fixture-OLD-database"), { mode: 0o600 });
  const backupDir = path.join(dir, "backup");
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const programDir = path.join(dir, "program");
  const unitPath = writeOwnedUnit(path.join(dir, "config", "systemd", "user", "nexcab.service"), programDir, dir);
  const configPath = path.join(dir, "config.toml");
  writeVerificationConfig(configPath, { daemon: { gateway: "127.0.0.1:0" } });
  const ctx = {
    options: { service: true },
    prefix: dir,
    home: dir,
    programDir,
    unitPath,
    configPath,
    dbPath,
    dataDir,
    lockPath: path.join(dataDir, "nexcab.lock"),
    stateDir,
    stateFile: path.join(stateDir, ".upgrade-state.json"),
  };
  const ledger = {
    opid,
    tool: ENGINE.TOOL,
    phase: "in-progress",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    prefix: dir,
    home: dir,
    program_dir: ctx.programDir,
    source: {},
    target: {},
    service: { managed_by_systemd: true, active: "active" },
    backup_dir: backupDir,
    artifacts: { pre_db: oldDbPath },
    steps: {},
    service_policy: true,
    post_verified_db_sha256: null,
    failure: null,
    switch_progress: 4,
  };
  return { dir, ctx, ledger, dbPath, oldDbPath, backupDir, liveDigest: fileSha256(dbPath) };
}


// Python stand-in for the verification daemon: binds the configured gateway
// port (so the real gateway listen + socket ownership check passes), ignores
// SIGTERM, and holds the home instance lock through a setsid flock holder so
// the post-verification stop can never be confirmed.
function stubDaemonHoldsLockPython(port) {
  return `#!/usr/bin/env python3
import os, signal, socket, subprocess, sys, time
home = ""
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--home" and i + 1 < len(args):
        home = args[i + 1]
signal.signal(signal.SIGTERM, signal.SIG_IGN)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", ${port}))
sock.listen(8)
os.makedirs(os.path.join(home, "data"), exist_ok=True)
lock = os.path.join(home, "data", "nexcab.lock")
holder = subprocess.Popen(["flock", "-x", lock, "-c", "sleep 60"], start_new_session=True)
try:
    with open(os.path.join(home, "test-lock-holder.pid"), "w") as handle:
        handle.write(str(holder.pid))
except OSError:
    pass
probe = 0
while probe < 400:
    try:
        result = subprocess.run(["flock", "-xn", lock, "true"])
        if result.returncode != 0:
            break
    except OSError:
        break
    probe += 1
    time.sleep(0.05)
while True:
    time.sleep(0.2)
`;
}


const STUB_CLI_READY = `#!/bin/sh
# Test-only stand-in for the installed CLI.
case "$1" in
  status)
    echo "software_version: 0.2.0"
    echo "node_id: fixture-node-id"
    echo "schema_version: 1"
    ;;
  service)
    ;;
esac
exit 0
`;


// A stub verification daemon that refuses to start and exits immediately.
const STUB_DAEMON_EARLY_EXIT = `#!/bin/sh
# Test-only stand-in for the production verification daemon (nexcabd).
echo "fixture: refusing to start" >&2
exit 1
`;


// A stub installed CLI whose status command never succeeds, so readiness can
// only end through the synchronous liveness probe or the timeout.
const STUB_CLI_NEVER_READY = `#!/bin/sh
# Test-only stand-in for the installed CLI.
exit 1
`;


function makeTransientVerifyFixture(label, { daemonScript, cliScript, gateway = "127.0.0.1:0" }) {
  const fixture = makeVerifyFixture(label);
  fixture.ledger.service = { managed_by_systemd: false, active: "inactive" };
  writeVerificationConfig(fixture.ctx.configPath, { daemon: { gateway } });
  const binDir = path.join(fixture.ctx.programDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(path.join(binDir, "nexcabd"), daemonScript, { mode: 0o755 });
  fs.writeFileSync(path.join(binDir, "nexcab"), cliScript, { mode: 0o755 });
  return fixture;
}

function makeTransientPreflight() {
  return {
    upgradeDeclaration: null,
    service: { managed_by_systemd: false, active: "inactive" },
    targetVersion: "0.2.0",
    nodeId: "fixture-node-id",
    config: { daemon: { gateway: "127.0.0.1:0" } },
  };
}


// Release the stub daemon's background lock holder: setsid made it the
// leader of its own process group, so a group signal closes the inherited
// lock fd deterministically. Best effort only.
function releaseStubLockHolder(dir) {
  let pid = null;
  try {
    pid = Number.parseInt(fs.readFileSync(path.join(dir, "test-lock-holder.pid"), "utf8").trim(), 10);
  } catch {
    // The daemon may never have reached the holder spawn.
  }
  if (!Number.isInteger(pid) || pid <= 0) return;
  try {
    process.kill(-pid, "SIGKILL"); // the holder's process group
  } catch {
    // The group may already be gone.
  }
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // The process may already be gone.
  }
}


// Clean up the verification runtime directory the tool mkdtemp'd under
// the suite temp root; the fixture itself stays for
// the suite's exit cleanup, like the other unit fixtures.
function cleanupVerifyRuntime(ledger) {
  const runtime = ledger.artifacts && ledger.artifacts.verify_runtime;
  if (runtime && path.dirname(runtime) === TMP_ROOT) fs.rmSync(runtime, { recursive: true, force: true });
}


// Isolated restore uses the same child-exit and free-lock checks as upgrade.
const STUB_RESTORE_DAEMON_CLEAN = `#!/usr/bin/env python3
import os, re, signal, socket, sys, time
home = sys.argv[sys.argv.index("--home") + 1]
text = open(os.path.join(home, "config.toml"), "r", encoding="utf-8").read()
match = re.search(r'gateway\\s*=\\s*"([^"]+)"', text)
host, port = match.group(1).rsplit(":", 1)
host = host.strip("[]")
sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((host, int(port)))
sock.listen(16)
while True:
    time.sleep(0.2)
`;

// Test-only stand-in that ignores SIGTERM from the first line and holds the
// new-root instance lock through a detached setsid flock holder which
// outlives it; the process exits only after SIGKILL while the lock stays held.
const STUB_RESTORE_DAEMON_STUCK = `#!/usr/bin/env python3
import os, re, signal, socket, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
home = sys.argv[sys.argv.index("--home") + 1]
lock = os.path.join(home, "data", "nexcab.lock")
os.makedirs(os.path.join(home, "data"), exist_ok=True)
holder = subprocess.Popen(["flock", "-x", lock, "-c", "sleep 60"], start_new_session=True)
with open(os.path.join(home, "test-lock-holder.pid"), "w", encoding="utf-8") as handle:
    handle.write(str(holder.pid))
text = open(os.path.join(home, "config.toml"), "r", encoding="utf-8").read()
match = re.search(r'gateway\\s*=\\s*"([^"]+)"', text)
host, port = match.group(1).rsplit(":", 1)
host = host.strip("[]")
sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((host, int(port)))
sock.listen(16)
while True:
    time.sleep(0.2)
`;


// A stub installed CLI that reports a ready status with the given node id, so
// the restored-root readiness poll and the node_id check behave like a real
// installation (matching or mismatching the recorded identity).
function stubRestoreCli(nodeId) {
  return `#!/bin/sh
# Test-only stand-in for the installed CLI.
case "$1" in
  status)
    sleep 0.3
    echo "software_version: 0.1.0"
    echo "node_id: ${nodeId}"
    echo "schema_version: 1"
    ;;
  service)
    ;;
esac
exit 0
`;
}


// A fabricated restore-to-new-root scene: a backup directory carrying stub
// program binaries (a daemon script plus a ready-status CLI), a fabricated
// CURRENT installation whose database digest is asserted untouched, and
// fresh restore targets that do not exist yet. The recorded identity is
// "fixture-restored-node"; tests pass a different CLI node id to force the
// verification-failure branches.
function makeRestoreNewRootFixture(label, { daemonScript, cliNodeId }) {
  const base = makeTempDir(label);
  const backupDir = path.join(base, "backup");
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(backupDir, 0o700);
  const opid = "fixture-restore-opid";
  const backupBin = path.join(backupDir, "program", "bin");
  fs.mkdirSync(backupBin, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(backupBin, "nexcabd"), daemonScript, { mode: 0o755 });
  fs.writeFileSync(path.join(backupBin, "nexcab"), stubRestoreCli(cliNodeId), { mode: 0o755 });
  const backupHome = path.join(backupDir, "home");
  fs.mkdirSync(path.join(backupHome, "identity"), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(backupHome, "identity", "node.txt"), `fixture-identity ${cliNodeId}\n`, { mode: 0o600 });
  const gatewayPort = freeTcpPort();
  fs.writeFileSync(
    path.join(backupHome, "config.toml"),
    `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${gatewayPort}"\n`,
    { mode: 0o600 },
  );
  fs.mkdirSync(path.join(backupHome, "data"), { recursive: true, mode: 0o700 });
  const dbPath = path.join(backupHome, "data", "nexcab.sqlite");
  const createDb = run("python3", ["-c", `
import sqlite3, sys
path, node_id, tables, application_id = sys.argv[1], sys.argv[2], sys.argv[3].split(","), int(sys.argv[4])
conn = sqlite3.connect(path)
conn.execute("PRAGMA application_id = %d" % application_id)
conn.execute("PRAGMA user_version = 1")
for table in tables:
    if table == "local_identity":
        conn.execute("CREATE TABLE local_identity (node_id TEXT PRIMARY KEY, created_at INTEGER)")
    else:
        conn.execute("CREATE TABLE \\"" + table + "\\" (id INTEGER PRIMARY KEY)")
conn.execute("INSERT INTO local_identity (node_id, created_at) VALUES (?, 1)", (node_id,))
conn.commit()
conn.close()
`, dbPath, "fixture-restored-node", ["local_identity", ...ENGINE.PROTECTED_TABLES].join(","), String(ENGINE.APPLICATION_ID)]);
  if (createDb.status !== 0) throw new Error(`fixture backup db creation failed: ${createDb.stderr}`);
  fs.chmodSync(dbPath, 0o600);
  const files = [];
  const walk = (relative) => {
    const full = relative ? path.join(backupDir, relative) : backupDir;
    for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      const childFull = path.join(backupDir, child);
      if (entry.isDirectory()) {
        walk(child);
      } else {
        files.push({
          path: child,
          sha256: fileSha256(childFull),
          size: fs.statSync(childFull).size,
          mode: (fs.statSync(childFull).mode & 0o7777).toString(8).padStart(4, "0"),
        });
      }
    }
  };
  walk("");
  const metadata = {
    opid,
    created_at: new Date().toISOString(),
    source_version: "0.1.0",
    target_version: "0.1.0",
    db_user_version: 1,
    db_application_id: ENGINE.APPLICATION_ID,
    node_id: "fixture-restored-node",
    db_backup_method: "fixture",
    prefix: path.join(base, "prefix-current"),
    home: path.join(base, "home-current"),
    program_dir: path.join(base, "prefix-current", "lib", "nexcab"),
    db_mode: "0600",
    config_mode: "0600",
    files,
  };
  metadata.permission_digest = permissionDigest(metadata);
  fs.writeFileSync(path.join(backupDir, "metadata.json"), `${JSON.stringify(metadata, null, 2)}\n`, { mode: 0o600 });
  fs.writeFileSync(path.join(backupDir, ".backup-owner.json"), `${JSON.stringify({ opid, tool: ENGINE.TOOL, created_at: metadata.created_at }, null, 2)}\n`, { mode: 0o600 });

  const currentPrefix = path.join(base, "prefix-current");
  const currentProgramDir = path.join(currentPrefix, "lib", "nexcab");
  fs.mkdirSync(currentProgramDir, { recursive: true });
  const currentHome = path.join(base, "home-current");
  fs.mkdirSync(currentHome, { recursive: true, mode: 0o700 });
  const currentDb = path.join(currentHome, "data", "nexcab.sqlite");
  fs.mkdirSync(path.dirname(currentDb), { recursive: true });
  fs.writeFileSync(currentDb, Buffer.from("fixture-CURRENT-database"), { mode: 0o600 });

  const ctx = { home: currentHome, programDir: currentProgramDir, prefix: currentPrefix };
  const options = {
    restorePrefix: path.join(base, "prefix-new"),
    restoreHome: path.join(base, "home-new"),
    json: false,
  };
  return {
    base,
    backupDir,
    metadata,
    ctx,
    options,
    currentHome,
    currentDb,
    currentDigest: fileSha256(currentDb),
    newProgramDir: path.join(options.restorePrefix, "lib", "nexcab"),
    newHome: options.restoreHome,
    newLockPath: path.join(options.restoreHome, "data", "nexcab.lock"),
  };
}


function runRestoreNewRoot(f) {
  return OPS.__test.restoreToNewRoot(f.ctx, f.options, f.backupDir, f.metadata);
}


// The restore-to-new-root verification runtime directories the tool mkdtemp's
// under the suite temp root. Tests diff the listing
// around the call to observe creation/cleanup deterministically.
function listRestoreRuntimeDirs() {
  return fs.readdirSync(TMP_ROOT).filter((name) => name.startsWith("nx-rest-"));
}


function cleanupRestoreRuntimes(beforeSet) {
  for (const name of listRestoreRuntimeDirs()) {
    if (!beforeSet.has(name)) {
      fs.rmSync(path.join(TMP_ROOT, name), { recursive: true, force: true });
    }
  }
}


// --- review r6 regressions ------------------------------------------------------

// Repackage a Linux archive after mutating manifest.json. SHA256SUMS is
// recomputed so the in-package verification passes and the intended preflight
// rejection is the one observed. Test orchestration only.
function repackWithManifestMutation(work, sourceArchive, mutate) {
  const dir = path.join(work, "tamper-tree");
  fs.mkdirSync(dir, { recursive: true });
  const extracted = run("tar", ["-xzpf", sourceArchive, "-C", dir]);
  assert.equal(extracted.status, 0, `tar extract failed: ${extracted.stderr}`);
  const manifestPath = path.join(dir, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  mutate(manifest);
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  const files = [];
  const walk = (relative) => {
    const full = path.join(dir, relative);
    for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(child);
      else if (entry.isFile() && entry.name !== "SHA256SUMS") files.push(child);
    }
  };
  walk("");
  const lines = files
    .sort()
    .map((relative) => `${fileSha256(path.join(dir, relative))}  ${relative}`);
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), `${lines.join("\n")}\n`);
  const output = path.join(work, "repacked.tar.gz");
  const tar = run("tar", ["-czf", output, "-C", dir, ...files.concat("SHA256SUMS")]);
  assert.equal(tar.status, 0, `tar create failed: ${tar.stderr}`);
  return output;
}


function listenEphemeral() {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => socket.end());
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}


function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}


function listenOn(host, port) {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => socket.end());
    server.on("error", reject);
    server.listen({ host, port }, () => {
      resolve({ server, port: server.address().port });
    });
  });
}


async function closedPort() {
  const { server, port } = await listenEphemeral();
  await closeServer(server);
  return port;
}


function makeSystemdVerifyFixture(label, { statusFields, serviceListStatus = 0, gateway = "127.0.0.1:0", config, mainPid = process.pid }) {
  const f = makeVerifyFixture(label);
  writeVerificationConfig(f.ctx.configPath, config || { daemon: { gateway } });
  const binDir = path.join(f.ctx.programDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });
  const lines = ["#!/bin/sh", 'case "$1" in', "  status)"];
  for (const [key, value] of Object.entries(statusFields)) {
    lines.push(`    echo "${key}: ${value}"`);
  }
  lines.push("    ;;", `  service) exit ${serviceListStatus} ;;`, "  *) ;;", "esac", "exit 0", "");
  fs.writeFileSync(path.join(binDir, "nexcab"), lines.join("\n"), { mode: 0o755 });
  const stub = makeSystemctlStub(path.join(f.dir, "sysd"), { stop: 0, start: 0, active: "inactive", mainPid });
  const preflight = {
    upgradeDeclaration: null,
    service: { managed_by_systemd: true, active: "active" },
    targetVersion: "0.1.0",
    nodeId: "fixture-node-id",
    config: config || { daemon: { gateway } },
  };
  return { ...f, stub, preflight };
}


function runSystemdVerify(f) {
  const realPath = process.env.PATH;
  let thrown = null;
  let result = null;
  try {
    process.env.PATH = `${f.stub.binDir}:${realPath}`;
    result = OPS.__test.verifyUpgrade(f.ctx, f.ledger, f.preflight);
  } catch (error) {
    thrown = error;
  } finally {
    process.env.PATH = realPath;
  }
  return { thrown, result };
}


function stopTestDaemonPid(pid) {
  if (!pid) return;
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    return;
  }
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    try {
      process.kill(pid, 0);
    } catch {
      return;
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  }
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // Already gone.
  }
}


// --- B3: crash recovery and migration idempotency ----------------------------

const CRASH_SUCCESSOR_SPEC = {
  version: "0.2.0",
  fromVersions: ["0.1.0"],
  schemaFrom: 1,
  schemaTo: 2,
  plan: [{ version: 2, name: "fixture_upgrade_marker", sql: "CREATE TABLE fixture_upgrade_marker (id INTEGER PRIMARY KEY, note TEXT)" }],
};


// Build a real pre-cutover operation state (through the production stage
// functions) so the partial-switch evidence tests can simulate a crash
// between a rename and its ledger checkpoint deterministically without any
// production pause hook.
function prepareSwitchState(scene, bArchive, bExtract) {
  const workDir = fs.mkdtempSync(path.join(scene.work, "partial-switch-"));
  const bpkg = ENGINE.extractVerifiedPackage(bArchive, workDir);
  const realHome = process.env.HOME;
  let ctx;
  try {
    process.env.HOME = scene.homeRoot;
    ctx = OPS.__test.resolveContext({
      prefix: scene.prefix,
      home: scene.home,
      archive: bArchive,
      expectedSha256: fileSha256(bArchive),
      service: false,
      json: true,
    });
  } finally {
    process.env.HOME = realHome;
  }
  const opid = ENGINE.makeOpId();
  const defaultBackup = path.join(ctx.prefix, "backups", `nexcab-${opid}`);
  const ledger = OPS.__test.newLedger(ctx, {
    opid,
    source: { version: ctx.record.VERSION, db_user_version: null, node_id: null },
    target: {
      version: bpkg.manifest.version,
      archive_sha256: fileSha256(bArchive),
      archive_path: path.resolve(bArchive),
      schema_to: null,
    },
    service: null,
    backupDir: defaultBackup,
  });
  OPS.__test.saveLedger(ctx, ledger);
  OPS.__test.stepIntent(ctx, ledger, "preflight");
  const preflight = OPS.__test.preflightChecks(ctx, bpkg, opid);
  ledger.source.db_user_version = preflight.dbInfo.user_version;
  ledger.source.node_id = preflight.nodeId;
  ledger.target.schema_to = preflight.upgradeDeclaration
    ? preflight.upgradeDeclaration.schema.to
    : preflight.dbInfo.user_version;
  ledger.service = preflight.service;
  OPS.__test.stepResult(ctx, ledger, "preflight", "ok", "direct state setup");
  OPS.__test.stepIntent(ctx, ledger, "stopped");
  OPS.__test.stepResult(ctx, ledger, "stopped", "ok", "direct state setup");
  OPS.__test.stepIntent(ctx, ledger, "backed-up");
  OPS.__test.takeBackup(ctx, ledger, preflight);
  OPS.__test.saveLedger(ctx, ledger);
  OPS.__test.stepResult(ctx, ledger, "backed-up", "ok", ledger.backup_dir);
  OPS.__test.stepIntent(ctx, ledger, "prepared");
  const staging = OPS.__test.prepareStaging(ctx, ledger, bpkg, preflight);
  OPS.__test.stepResult(ctx, ledger, "prepared", "ok", "direct state setup");
  OPS.__test.stepIntent(ctx, ledger, "migrated");
  OPS.__test.migrateStaging(ctx, ledger, bpkg, preflight, staging);
  const oldProgram = `${ctx.programDir}.old-${opid}`;
  const preDb = path.join(ctx.dataDir, `.nexcab-upgrade-${opid}.pre.sqlite`);
  const preConfig = path.join(ctx.home, `.nexcab-upgrade-${opid}.pre.toml`);
  ledger.artifacts.old_program = oldProgram;
  ledger.artifacts.pre_db =
    preflight.upgradeDeclaration && preflight.upgradeDeclaration.migration ? preDb : null;
  ledger.artifacts.pre_config = ledger.artifacts.config_stage ? preConfig : null;
  ledger.switch_progress = 0;
  OPS.__test.saveLedger(ctx, ledger);
  OPS.__test.stepIntent(ctx, ledger, "switched");
  return { ctx, ledger, bpkg, staging, oldProgram, preDb, preConfig, workDir };
}


// --- B4: business state preservation and real-daemon post-upgrade checks ------

function freeTcpPort() {
  const result = run("python3", ["-c", `
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
`]);
  if (result.status !== 0) throw new Error(`freeTcpPort failed: ${result.stderr}`);
  return Number.parseInt(result.stdout.trim(), 10);
}


function tcpConnect(port, timeoutSeconds = 2) {
  const result = run("python3", ["-c", `
import socket, sys
sock = socket.socket()
sock.settimeout(float(sys.argv[2]))
try:
    sock.connect(("127.0.0.1", int(sys.argv[1])))
    print("ok")
except OSError:
    print("fail")
finally:
    sock.close()
`, String(port), String(timeoutSeconds)]);
  return result.stdout.trim() === "ok";
}


const PY_MSGPACK_SEED = `
import json, sqlite3, struct, sys

def pack(obj):
    if obj is None:
        return b"\\xc0"
    if obj is True:
        return b"\\xc3"
    if obj is False:
        return b"\\xc2"
    if isinstance(obj, int):
        if 0 <= obj < 128:
            return bytes([obj])
        if -32 <= obj < 0:
            return bytes([obj & 0xff])
        if 0 <= obj < 256:
            return b"\\xcc" + bytes([obj])
        if 0 <= obj < 65536:
            return b"\\xcd" + struct.pack(">H", obj)
        if 0 <= obj < 2**32:
            return b"\\xce" + struct.pack(">I", obj)
        return b"\\xcf" + struct.pack(">Q", obj)
    if isinstance(obj, str):
        data = obj.encode("utf-8")
        n = len(data)
        if n < 32:
            return bytes([0xa0 | n]) + data
        if n < 256:
            return b"\\xd9" + bytes([n]) + data
        if n < 65536:
            return b"\\xda" + struct.pack(">H", n) + data
        return b"\\xdb" + struct.pack(">I", n) + data
    if isinstance(obj, (list, tuple)):
        n = len(obj)
        if n < 16:
            header = bytes([0x90 | n])
        elif n < 65536:
            header = b"\\xdc" + struct.pack(">H", n)
        else:
            header = b"\\xdd" + struct.pack(">I", n)
        return header + b"".join(pack(item) for item in obj)
    if isinstance(obj, dict):
        n = len(obj)
        if n < 16:
            header = bytes([0x80 | n])
        elif n < 65536:
            header = b"\\xde" + struct.pack(">H", n)
        else:
            header = b"\\xdf" + struct.pack(">I", n)
        return header + b"".join(pack(key) + pack(value) for key, value in obj.items())
    raise TypeError(type(obj))

db, peer, other, grant, entry, port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
conn = sqlite3.connect(db)
conn.isolation_level = None
conn.execute("PRAGMA journal_mode = DELETE")
conn.execute("BEGIN IMMEDIATE")
# Consume every existing invite so a pending invite cannot be resurrected.
conn.execute("UPDATE invites SET state = 'consumed', applicant = ?, operation_id = 'op-consumed'", (peer,))
if conn.execute("SELECT COUNT(*) FROM invites").fetchone()[0] == 0:
    conn.execute(
        "INSERT INTO invites (nonce_hash, mode, expires_at, state, applicant, operation_id) VALUES ('fixture-nonce', 'mutual', 9999999999, 'consumed', ?, 'op-consumed')",
        (peer,),
    )
# Active outbound relation bound to the projection grant, plus a revoked
# inbound relation that must never be resurrected or lose its epoch.
conn.execute(
    "INSERT OR REPLACE INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?, 'outbound', 'active', 2, ?, 'op-active')",
    (peer, grant),
)
conn.execute(
    "INSERT OR REPLACE INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?, 'inbound', 'revoked', 4, ?, 'op-revoked')",
    (other, "22" * 32),
)
conn.execute(
    "INSERT OR REPLACE INTO peers (node_id, key, name, addresses) VALUES (?, '', 'fixture-peer', '')",
    (peer,),
)
conn.execute(
    "INSERT OR REPLACE INTO remote_directory_watermarks (source_node_id, version, digest) VALUES (?, 7, ?)",
    (peer, "a" * 64),
)
snapshot = {
    "type": "directory.update",
    "body": {
        "node_id": peer,
        "node_name": "fixture-peer",
        "version": 7,
        "grant_id": grant,
        "entries": [
            {
                "service": {
                    "entry_id": entry,
                    "name": "Fixed TCP",
                    "endpoint_type": "tcp_port",
                    "group_id": "remote",
                    "group_name": "Remote",
                },
                "status": "unknown",
                "last_updated": 1700000000,
            }
        ],
    },
}
conn.execute(
    "INSERT OR REPLACE INTO remote_directory_projections (source_node_id, node_name, version, grant_id, snapshot) VALUES (?, 'fixture-peer', 7, ?, ?)",
    (peer, grant, pack(snapshot)),
)
conn.execute(
    "INSERT OR REPLACE INTO tcp_mappings (source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at) VALUES (?, ?, ?, 'manual', 'active', NULL, 0)",
    (peer, entry, port),
)
conn.execute("COMMIT")
conn.close()
`;


const PY_BUSINESS_QUERY = `
import json, sqlite3, sys
db, peer, other = sys.argv[1], sys.argv[2], sys.argv[3]
conn = sqlite3.connect("file:" + db + "?mode=ro", uri=True)
out = {}
out["invites"] = [list(row) for row in conn.execute("SELECT nonce_hash, state, applicant, operation_id FROM invites ORDER BY nonce_hash")]
row = conn.execute("SELECT state, epoch, grant_id FROM relations WHERE peer = ? AND direction = 'inbound'", (other,)).fetchone()
out["revoked_relation"] = list(row) if row else None
row = conn.execute("SELECT state, epoch, grant_id FROM relations WHERE peer = ? AND direction = 'outbound'", (peer,)).fetchone()
out["active_relation"] = list(row) if row else None
row = conn.execute("SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?", (peer,)).fetchone()
out["watermark"] = list(row) if row else None
out["tcp_mappings"] = [list(row) for row in conn.execute("SELECT source_node_id, entry_id, assigned_port, mode, state FROM tcp_mappings ORDER BY source_node_id, entry_id")]
conn.close()
print(json.dumps(out, sort_keys=True))
`;


function seedBusinessState(dbPath, { peer, other, grant, entry, port }) {
  const result = spawnSync("python3", ["-c", PY_MSGPACK_SEED, dbPath, peer, other, grant, entry, String(port)], {
    encoding: "utf8",
    timeout: 60000,
  });
  if (result.status !== 0) throw new Error(`seedBusinessState failed: ${result.stderr}`);
}


function businessState(dbPath, { peer, other }) {
  const result = run("python3", ["-c", PY_BUSINESS_QUERY, dbPath, peer, other]);
  if (result.status !== 0) throw new Error(`businessState failed: ${result.stderr}`);
  return JSON.parse(result.stdout);
}


const UPSTREAM_HTTP_SCRIPT = `
import http.server, sys
port = int(sys.argv[1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"fixture-upstream-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
server.serve_forever()
`;


async function setupBusinessScene(label) {
  const work = makeTempDir(label);
  const homeRoot = path.join(work, "home-root");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "data");
  const runtimeDir = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  prepareRuntime(runtimeDir);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.chmodSync(home, 0o700);
  const usedPorts = new Set();
  const pickPort = () => {
    let value = freeTcpPort();
    while (usedPorts.has(value)) value = freeTcpPort();
    usedPorts.add(value);
    return value;
  };
  const gatewayPort = pickPort();
  const upstreamPort = pickPort();
  const fixedPort = pickPort();
  fs.writeFileSync(
    path.join(home, "config.toml"),
    `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${gatewayPort}"\n`,
  );
  fs.mkdirSync(path.join(home, "services"), { recursive: true, mode: 0o700 });
  fs.writeFileSync(
    path.join(home, "services", "web.toml"),
    `name = "Web"\nvisibility = "local"\nenabled = true\n\n[[entries]]\nid = "http"\nname = "Web HTTP"\nendpoint_type = "http_path"\nendpoint = "/web/"\nupstream = "http://127.0.0.1:${upstreamPort}"\n`,
  );
  const aArchive = buildLinuxPackage(path.join(work, "dist-a"), "0.1.0");
  const aExtract = extractArchive(aArchive, path.join(work, "extract-a"));
  const installed = install(aExtract, prefix, home, { HOME: homeRoot });
  if (installed.status !== 0) throw new Error(`install of A failed: ${installed.stderr}`);
  const installDir = path.join(prefix, "lib", "nexcab");
  const lockPath = path.join(home, "data", "nexcab.lock");
  const daemon = startDaemon(installDir, home, runtimeDir);
  try {
    const status = await waitForStatus(installDir, runtimeDir);
    if (status.status !== 0) throw new Error(`business scene daemon did not become ready: ${status.stderr}`);
    const invite = runInstalledCli(installDir, runtimeDir, ["invite", "--mode", "mutual", "--ttl", "600"]);
    if (invite.status !== 0) throw new Error(`business invite failed: ${invite.stderr}`);
  } finally {
    await stopDaemon(daemon, lockPath);
  }
  const dbPath = path.join(home, "data", "nexcab.sqlite");
  const peer = "ab".repeat(32);
  const other = "cd".repeat(32);
  const grant = "ef".repeat(32);
  const entry = "fixed-entry";
  seedBusinessState(dbPath, { peer, other, grant, entry, port: fixedPort });
  const before = {
    nodeId: dbSnapshot(dbPath).node_id,
    config: configDigest(path.join(home, "config.toml")),
    business: businessState(dbPath, { peer, other }),
  };
  return {
    work,
    homeRoot,
    prefix,
    home,
    runtimeDir,
    installDir,
    lockPath,
    dbPath,
    configPath: path.join(home, "config.toml"),
    gatewayPort,
    upstreamPort,
    fixedPort,
    peer,
    other,
    grant,
    entry,
    before,
  };
}



function spawnLedgerKillWatcher(targetPid, stateFile, predicateCode, timeoutMs = 180000) {
  const watcherCode = `
const fs = require("node:fs");
const [pidText, stateFile] = process.argv.slice(1);
const targetPid = Number(pidText);
const waitArray = new Int32Array(new SharedArrayBuffer(4));
const started = Date.now();
while (true) {
  let ledger = null;
  try { ledger = JSON.parse(fs.readFileSync(stateFile, "utf8")); } catch { ledger = null; }
  let match = false;
  if (ledger) {
    try { match = (function (ledger) { ${predicateCode} })(ledger) === true; } catch { match = false; }
  }
  if (match) {
    try { process.kill(-targetPid, "SIGKILL"); } catch {}
    try { process.kill(targetPid, "SIGKILL"); } catch {}
    process.stdout.write("KILLED\\n");
    break;
  }
  if (Date.now() - started > ${timeoutMs}) process.exit(3);
  Atomics.wait(waitArray, 0, 0, 0);
}
`;
  return spawn(process.execPath, ["-e", watcherCode, String(targetPid), stateFile], { stdio: ["ignore", "pipe", "pipe"] });
}


// A Python daemon stub that binds the configured gateway port and exits on
// SIGTERM (used to exercise the transient verification path with a live
// gateway listener owned by the child process).
function stubDaemonListenPython(port) {
  return `#!/usr/bin/env python3
import socket, time
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", ${port}))
sock.listen(8)
while True:
    time.sleep(0.2)
`;
}


function sceneUnitPath(scene) {
  const configHome = process.env.XDG_CONFIG_HOME || path.join(scene.homeRoot, ".config");
  return path.join(configHome, "systemd", "user", "nexcab.service");
}


// Prepare a scene whose original instance is an owned active managed service
// (an owned unit + a PATH systemctl stub backed by a real daemon holding the
// home instance lock and listening on the configured gateway). Test
// orchestration only: production has no service stub or fault switch.
// A systemd stub that launches a real daemon on start, kills it on stop and
// answers MainPID/is-active from the live pid file. Used by the
// active-service upgrade tests (--service stop/start and verified recovery).
function makeServiceLifecycleStub(dir, { runtimeDir, daemonPath, home }) {
  fs.mkdirSync(dir, { recursive: true });
  const binDir = path.join(dir, "stub-bin");
  fs.mkdirSync(binDir, { recursive: true });
  const logPath = path.join(dir, "systemctl-calls.log");
  const pidFile = path.join(dir, "restored.pid");
  const script = [
    "#!/bin/sh",
    `echo "$*" >> ${JSON.stringify(logPath)}`,
    'case "$*" in',
    '  *"show -p MainPID --value nexcab.service")',
    `    if [ -f ${JSON.stringify(pidFile)} ]; then pid=$(cat ${JSON.stringify(pidFile)}); if kill -0 "$pid" 2>/dev/null; then echo "$pid"; else rm -f ${JSON.stringify(pidFile)}; echo 0; fi; else echo 0; fi`,
    "    exit 0 ;;",
    '  *"start nexcab.service")',
    `    XDG_RUNTIME_DIR=${JSON.stringify(runtimeDir)} setsid ${JSON.stringify(daemonPath)} --home ${JSON.stringify(home)} </dev/null >/dev/null 2>&1 &`,
    `    echo $! > ${JSON.stringify(pidFile)}`,
    "    exit 0 ;;",
    '  *"stop nexcab.service")',
    `    if [ -f ${JSON.stringify(pidFile)} ]; then pid=$(cat ${JSON.stringify(pidFile)}); kill "$pid" 2>/dev/null; rm -f ${JSON.stringify(pidFile)}; fi`,
    "    exit 0 ;;",
    '  *"is-active nexcab.service")',
    `    if [ -f ${JSON.stringify(pidFile)} ]; then pid=$(cat ${JSON.stringify(pidFile)}); if kill -0 "$pid" 2>/dev/null; then echo active; else rm -f ${JSON.stringify(pidFile)}; echo inactive; fi; else echo inactive; fi`,
    "    exit 0 ;;",
    `  *"show-environment") echo "XDG_RUNTIME_DIR=${runtimeDir}"; exit 0 ;;`,
    '  *"is-system-running") exit 0 ;;',
    '  *"is-enabled nexcab.service") echo disabled; exit 1 ;;',
    "esac",
    "exit 0",
    "",
  ].join("\n");
  fs.writeFileSync(path.join(binDir, "systemctl"), script, { mode: 0o755 });
  return {
    binDir,
    pidFile,
    readLog: () => readFileIfExists(logPath),
    readPid: () => {
      const text = readFileIfExists(pidFile).trim();
      return /^\d+$/.test(text) ? Number.parseInt(text, 10) : null;
    },
    stopDaemon: async () => {
      const raw = readFileIfExists(pidFile).trim();
      const pid = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : null;
      stopTestDaemonPid(pid);
      fs.rmSync(pidFile, { force: true });
    },
  };
}


async function prepareActiveServiceScene(scene, label) {
  const runtimeDir = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  prepareRuntime(runtimeDir);
  const unitPath = sceneUnitPath(scene);
  writeOwnedUnit(unitPath, scene.installDir, scene.home);
  const stub = makeServiceLifecycleStub(path.join(scene.work, `${label}-stub`), {
    runtimeDir,
    daemonPath: path.join(scene.installDir, "bin", "nexcabd"),
    home: scene.home,
  });
  const daemon = startDaemon(scene.installDir, scene.home, runtimeDir);
  let status;
  try {
    status = await waitForStatus(scene.installDir, runtimeDir);
    assert.equal(status && status.status, 0, `${label}: original active daemon did not become ready: ${status && combinedOutput(status)}`);
    fs.writeFileSync(stub.pidFile, `${daemon.pid}\n`);
  } catch (error) {
    await stopDaemon(daemon, scene.lockPath);
    throw error;
  }
  return { runtimeDir, unitPath, stub, daemon };
}


function serviceUpgradeEnv(scene, runtimeDir, stub, envExtra = {}) {
  return {
    ...process.env,
    HOME: scene.homeRoot,
    PATH: `${stub.binDir}:${process.env.PATH}`,
    XDG_RUNTIME_DIR: runtimeDir,
    ...envExtra,
  };
}


function spawnServiceUpgradeChild(bExtract, bArchive, scene, service, runtimeDir, stub, envExtra = {}) {
  const args = [
    path.join(bExtract, "upgrade.sh"),
    "--archive", bArchive,
    "--expected-sha256", fileSha256(bArchive),
    "--prefix", scene.prefix,
    "--home", scene.home,
    service ? "--service" : "--no-service",
    "--json",
  ];
  return spawn("bash", args, {
    env: serviceUpgradeEnv(scene, runtimeDir, stub, envExtra),
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
}


// Remove the suite's temp root once the process exits (each scene is already
// removed in its test's finally block; this clears the root itself).
process.on("exit", () => {
  try {
    fs.rmSync(TMP_ROOT, { recursive: true, force: true });
  } catch {
    // Best effort only.
  }
});

module.exports = {
  REPO_ROOT,
  ENGINE,
  OPS,
  sha256,
  fileSha256,
  run,
  makeTempDir,
  buildLinuxPackage,
  extractArchive,
  buildSuccessorPackage,
  freeGatewayPort,
  prepareRuntime,
  startDaemon,
  runInstalledCli,
  waitForStatus,
  stopDaemon,
  install,
  dbSnapshot,
  configDigest,
  setupScene,
  runUpgrade,
  parseUpgradeJson,
  readLedger,
  waitFor,
  combinedOutput,
  runUpgradeTool,
  recoverArgs,
  sampleSceneState,
  spawnUpgradeChild,
  killProcessGroup,
  killWhenLedgerMatches,
  waitChildExit,
  readFileIfExists,
  programLayout,
  PY_JOURNAL_WRITER,
  readMarker,
  withScene,
  makeSystemctlStub,
  writeOwnedUnit,
  serviceTestContext,
  holdInstanceLock,
  killHolder,
  makeVerifyFixture,
  stubDaemonHoldsLockPython,
  STUB_CLI_READY,
  STUB_DAEMON_EARLY_EXIT,
  STUB_CLI_NEVER_READY,
  makeTransientVerifyFixture,
  makeTransientPreflight,
  releaseStubLockHolder,
  cleanupVerifyRuntime,
  STUB_RESTORE_DAEMON_CLEAN,
  STUB_RESTORE_DAEMON_STUCK,
  makeRestoreNewRootFixture,
  runRestoreNewRoot,
  listRestoreRuntimeDirs,
  cleanupRestoreRuntimes,
  repackWithManifestMutation,
  listenEphemeral,
  closeServer,
  listenOn,
  closedPort,
  makeSystemdVerifyFixture,
  runSystemdVerify,
  stopTestDaemonPid,
  CRASH_SUCCESSOR_SPEC,
  prepareSwitchState,
  tcpConnect,
  businessState,
  UPSTREAM_HTTP_SCRIPT,
  setupBusinessScene,
  spawnLedgerKillWatcher,
  stubDaemonListenPython,
  prepareActiveServiceScene,
  spawnServiceUpgradeChild,
};
