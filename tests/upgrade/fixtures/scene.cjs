#!/usr/bin/env node
// Shared fixtures and helpers for the split upgrade test domains.
// Run the full suite through tests/upgrade/test-upgrade.js (aggregate entry).

"use strict";


const { spawn, spawnSync } = require("node:child_process");

const assert = require("node:assert");

const crypto = require("node:crypto");

const fs = require("node:fs");

const net = require("node:net");

const os = require("node:os");

const path = require("node:path");


const REPO_ROOT = path.resolve(__dirname, "../../..");

const PACKAGE_JS = require.resolve("../../../scripts/build/package.js");
const NETWORK_FIXTURE = path.join(__dirname, "network.cjs");
const WAL_WRITER = path.join(__dirname, "wal.cjs");
const DB = require("./database.cjs");

const native = require("./native.cjs");
const { ENGINE } = native;
const { PROTECTED_TABLES } = ENGINE;
const FIXTURE_NODE_ID = "f1".repeat(32);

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


function findBinaries() {
  const profile = process.env.NEXCAB_TEST_PROFILE === "release" ? "release" : "debug";
  const candidates = [];
  if (process.env.CARGO_TARGET_DIR) {
    candidates.push(path.join(process.env.CARGO_TARGET_DIR, profile));
  }
  candidates.push(path.join(REPO_ROOT, "target", profile));
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "nexcab")) && fs.existsSync(path.join(dir, "nexcabd"))) {
      return dir;
    }
  }
  const build = run("cargo", ["build", "--locked", "--bins", ...(profile === "release" ? ["--release"] : [])]);
  if (build.status !== 0) {
    throw new Error("no prebuilt nexcab/nexcabd found and build failed: " + (build.stderr || "").slice(0, 500));
  }
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "nexcab")) && fs.existsSync(path.join(dir, "nexcabd"))) {
      return dir;
    }
  }
  throw new Error("build completed but binaries were not found");
}


// Pin both executables for the suite. A concurrent Cargo invocation can
// replace the build outputs between packaging the baseline and its target.
const BIN_DIR = makeTempDir(".binaries");
const buildDir = findBinaries();
for (const name of ["nexcab", "nexcabd"]) {
  fs.copyFileSync(path.join(buildDir, name), path.join(BIN_DIR, name));
}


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


// Successor fixtures declare SQL steps. No executable driver is shipped.
function buildSuccessorPackage(work, label, spec) {
  const descriptor = {
    upgrade: {
      from_versions: spec.fromVersions,
      schema: { from: spec.schemaFrom, to: spec.schemaTo },
    },
  };
  if (spec.plan.length || spec.schemaFrom !== spec.schemaTo || spec.version !== spec.fromVersions[0]) {
    descriptor.upgrade.migration = { driver: "builtin", plan: spec.plan };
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


function startDaemon(installDir, home, runtimeDir, env = {}) {
  const child = spawn(path.join(installDir, "bin", "nexcabd"), home === undefined ? [] : ["--home", home], {
    env: { ...process.env, ...env, XDG_RUNTIME_DIR: runtimeDir },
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
  const homeArgs = home === undefined ? [] : ["--home", home];
  return run("bash", [path.join(extractDir, "install.sh"), "--prefix", prefix, ...homeArgs, "--no-service"], {
    env: { ...process.env, ...env },
  });
}


// Offline business-state snapshot: node id plus a stable per-table digest of
// every protected table (invites, relations, watermarks, tcp mappings, ...).
function dbSnapshot(dbPath) {
  return DB.dbSnapshot(dbPath, ["local_identity", ...PROTECTED_TABLES]);
}


function parseShellCommand(command) {
  // Capture the arguments POSIX sh would pass without executing the entry point.
  const capture = String.raw`printf '%s\0' "$@"`;
  const result = run("sh", ["-c", `set -- ${command}\n${capture}`]);
  assert.equal(result.status, 0, `manual command is not valid POSIX shell words: ${result.stderr}`);
  return result.stdout.split("\0").slice(0, -1);
}


function configDigest(configPath) {
  return fileSha256(configPath);
}


// The full installed-scene fixture: install A, run the daemon, create real
// business state (an invite and a private alias), stop cleanly, and snapshot everything the tests
// assert against. Returns the scene.
async function setupScene(label, aVersion, { defaultHome = false } = {}) {
  const work = makeTempDir(label);
  const homeRoot = path.join(work, "home-root");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, defaultHome ? ".nexcab" : "data");
  const runtimeDir = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  prepareRuntime(runtimeDir);
  const gatewayPort = await freeGatewayPort();
  prepareHome(home, gatewayPort);

  const aArchive = buildLinuxPackage(path.join(work, "dist-a"), aVersion);
  const aExtract = extractArchive(aArchive, path.join(work, "extract-a"));
  const env = { HOME: homeRoot, NEXCAB_HOME: undefined, XDG_CONFIG_HOME: path.join(homeRoot, ".config") };
  const installed = install(aExtract, prefix, defaultHome ? undefined : home, env);
  if (installed.status !== 0) {
    throw new Error(`install of A failed: ${installed.stderr}`);
  }
  const installDir = path.join(prefix, "lib", "nexcab");
  const lockPath = path.join(home, "data", "nexcab.lock");

  const daemon = startDaemon(installDir, defaultHome ? undefined : home, runtimeDir, env);
  try {
    const status = await waitForStatus(installDir, runtimeDir);
    if (status.status !== 0) {
      throw new Error(`A daemon did not become ready: ${status.stderr}`);
    }
    const invite = runInstalledCli(installDir, runtimeDir, ["node", "invite", "--mode", "mutual", "--ttl", "600"]);
    if (invite.status !== 0) {
      throw new Error(`creating business state failed: ${invite.stderr}`);
    }
    const assigned = runInstalledCli(installDir, runtimeDir, ["node", "alias", "ab".repeat(32), "Edge.Lan"]);
    if (assigned.status !== 0) throw new Error("creating a local alias failed: " + assigned.stderr);
  } finally {
    await stopDaemon(daemon, lockPath);
  }
  const dbPath = path.join(home, "data", "nexcab.sqlite");
  const configPath = path.join(home, "config.toml");
  const header = DB.readDatabaseHeader(dbPath);
  assert.deepEqual([header.write_version, header.read_version], [2, 2], "stopped fixture uses WAL");
  const snapshot = dbSnapshot(dbPath);
  const before = {
    nodeId: snapshot.node_id,
    tables: snapshot.tables,
    config: configDigest(configPath),
  };
  return { work, homeRoot, prefix, home, runtimeDir, installDir, aArchive, aExtract, lockPath, dbPath, configPath, before, gatewayPort };
}


function runUpgrade(extractB, archivePath, scene, extraArgs = [], envExtra = {}) {
  const digest = fileSha256(archivePath);
  const args = [
    "--archive", archivePath,
    "--expected-sha256", digest,
    "--prefix", scene.prefix,
    "--home", scene.home,
    "--no-service",
    "--json",
    ...extraArgs,
  ];
  return runUpgradeTool(extractB, args, scene, envExtra);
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


// Poll a test predicate until it holds or the timeout expires.
async function waitFor(predicate, timeoutMs, message) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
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
  const env = { ...process.env, HOME: scene.homeRoot, ...envExtra };
  if (envExtra.NEXCAB_FIXTURE_POINT) return native.runNative(args, { env });
  return run(path.join(extractB, "bin", "nexcab"), ["update", ...args], { env });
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
    "--archive", archivePath,
    "--expected-sha256", fileSha256(archivePath),
    "--prefix", scene.prefix,
    "--home", scene.home,
    "--no-service",
    "--json",
  ];
  return spawnOperation(extractB, args, { ...process.env, HOME: scene.homeRoot, ...envExtra });
}

function spawnOperation(extract, args, env) {
  const opts = { env, stdio: ["ignore", "pipe", "pipe"], detached: true };
  return env.NEXCAB_FIXTURE_POINT ? native.spawnNative(args, opts) : spawn(path.join(extract, "bin", "nexcab"), ["update", ...args], opts);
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


// --- tests -------------------------------------------------------------------

// Each test builds a full installed scene (packages carrying the 23MB/221MB
// debug binaries) under the temp root, which is often a small tmpfs. Every
// scene is removed in a finally block so peak usage stays at roughly one scene
// regardless of how many tests run.
async function withScene(label, aVersion, body, options) {
  const scene = await setupScene(label, aVersion, options);
  try {
    await body(scene);
  } finally {
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
}


function quoteShellArg(arg) {
  return "'" + arg.replaceAll("'", "'\\''") + "'";
}


// A PATH stub systemctl for the fault-matrix unit tests. Every invocation is
// appended to a log file (one line of joined argv per call); the stop/start
// exit codes and the is-active answer are baked into the script so the
// stubbed scene is deterministic. A managed holder instead follows start
// and stop and reports its real PID. show-environment fails (the engine falls
// back to the conventional runtime dir), is-system-running succeeds and
// is-enabled reports disabled.
function makeSystemctlStub(dir, behavior) {
  fs.mkdirSync(dir, { recursive: true });
  const binDir = path.join(dir, "stub-bin");
  fs.mkdirSync(binDir, { recursive: true });
  const logPath = path.join(dir, "systemctl-calls.log");
  const { holder } = behavior;
  const control = holder ? [
    `  *"show -p MainPID --value nexcab.service") cat ${quoteShellArg(holder.pidFile)}; exit 0 ;;`,
    '  *"stop nexcab.service")',
    `    pid=$(cat ${quoteShellArg(holder.pidFile)} 2>/dev/null)`,
    '    kill "$pid" 2>/dev/null || :',
    `    rm -f ${quoteShellArg(holder.readyFile)}; exit 0 ;;`,
    '  *"start nexcab.service")',
    `    : > ${quoteShellArg(holder.startFile)}`,
    "    i=0",
    '    while [ "$i" -lt 200 ]; do',
    `      [ -f ${quoteShellArg(holder.readyFile)} ] && exit 0`,
    "      sleep 0.05",
    "      i=$((i + 1))",
    "    done",
    "    exit 1 ;;",
    '  *"is-active nexcab.service")',
    `    pid=$(cat ${quoteShellArg(holder.pidFile)} 2>/dev/null)`,
    `    if [ -f ${quoteShellArg(holder.readyFile)} ] && kill -0 "$pid" 2>/dev/null; then echo active; else echo inactive; fi; exit 0 ;;`,
  ] : [
    `  *"show -p MainPID --value nexcab.service") echo "${behavior.mainPid === undefined ? 0 : behavior.mainPid}"; exit 0 ;;`,
    `  *"stop nexcab.service") exit ${behavior.stop === undefined ? 0 : behavior.stop} ;;`,
    `  *"start nexcab.service") exit ${behavior.start === undefined ? 0 : behavior.start} ;;`,
    `  *"is-active nexcab.service") echo "${behavior.active === undefined ? "inactive" : behavior.active}"; exit 0 ;;`,
  ];
  const script = [
    "#!/bin/sh",
    `echo "$*" >> ${quoteShellArg(logPath)}`,
    'case "$*" in',
    ...control,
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
  native.callNative({ op: "database-create", path: dbPath, node_id: FIXTURE_NODE_ID });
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


// A verification stand-in that owns its loopback socket. The stuck mode ignores
// SIGTERM and leaves a detached flock holder alive even after SIGKILL.
function stubVerificationDaemon(port, stuck = false, leaveJournal = false) {
  return `#!/usr/bin/env node
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");

async function main() {
  const home = process.argv[process.argv.indexOf("--home") + 1];
  if (${leaveJournal}) {
    process.on("SIGTERM", () => {
      fs.writeFileSync(path.join(home, "data", "nexcab.sqlite-journal"), "pending journal");
      process.exit(0);
    });
  }
  if (${stuck}) {
    process.on("SIGTERM", () => {});
    const lock = path.join(home, "data", "nexcab.lock");
    fs.mkdirSync(path.dirname(lock), { recursive: true });
    const holder = spawn("flock", ["-xF", lock, "sleep", "60"], { detached: true, stdio: "ignore" });
    fs.writeFileSync(path.join(home, "test-lock-holder.pid"), String(holder.pid));
    for (let probe = 0; probe < 400; probe++) {
      if (spawnSync("flock", ["-xn", lock, "true"]).status !== 0) break;
      await delay(50);
    }
  }
  let host = "127.0.0.1";
  let port = ${port ?? "null"};
  if (port === null) {
    const config = fs.readFileSync(path.join(home, "config.toml"), "utf8");
    const address = config.match(/gateway\\s*=\\s*"([^"]+)"/)[1];
    const colon = address.lastIndexOf(":");
    host = address.slice(0, colon).replace(/^\\[|\\]$/g, "");
    port = Number(address.slice(colon + 1));
  }
  net.createServer((socket) => socket.destroy()).listen({ host, port, backlog: 16 });
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
`;
}


const STUB_CLI_READY = `#!/bin/sh
# Test-only stand-in for the installed CLI.
case "$1" in
  status)
    echo "software_version: 0.2.0"
    echo "node_id: ${FIXTURE_NODE_ID}"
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
    nodeId: FIXTURE_NODE_ID,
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
const STUB_RESTORE_DAEMON_CLEAN = stubVerificationDaemon(null);
const STUB_RESTORE_DAEMON_STUCK = stubVerificationDaemon(null, true);


// Repack in the same short USTAR format as a real distribution.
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
  const entries = files.concat("SHA256SUMS").map((name) => {
    const file = path.join(dir, name);
    return { name, mode: fs.statSync(file).mode & 0o777, data: fs.readFileSync(file) };
  });
  fs.writeFileSync(output, require("../../../scripts/lib/archive.js").writeTarGz(entries));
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


function makeSystemdVerifyFixture(label, {
  statusFields, serviceListStatus = 0, serviceListCommand, gateway = "127.0.0.1:0", config, mainPid = process.pid, managedListener,
}) {
  const f = makeVerifyFixture(label);
  writeVerificationConfig(f.ctx.configPath, config || { daemon: { gateway } });
  const binDir = path.join(f.ctx.programDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });
  const lines = ["#!/bin/sh", 'case "$1" in', "  status)"];
  for (const [key, value] of Object.entries(statusFields)) {
    lines.push(`    echo "${key}: ${value}"`);
  }
  lines.push("    ;;", "  service)");
  if (serviceListCommand) {
    lines.push("    " + serviceListCommand(f).map(quoteShellArg).join(" ") + " || exit 1");
  }
  lines.push("    exit " + serviceListStatus + " ;;", "  *) ;;", "esac", "exit 0", "");
  fs.writeFileSync(path.join(binDir, "nexcab"), lines.join("\n"), { mode: 0o755 });
  const holder = managedListener && {
    pidFile: path.join(f.dir, "holder.pid"),
    startFile: path.join(f.dir, "holder.start"),
    readyFile: path.join(f.dir, "holder.ready"),
  };
  const stub = makeSystemctlStub(path.join(f.dir, "sysd"), { holder, mainPid });
  const preflight = {
    upgradeDeclaration: null,
    service: { managed_by_systemd: true, active: "active" },
    targetVersion: "0.1.0",
    nodeId: FIXTURE_NODE_ID,
    config: config || { daemon: { gateway } },
  };
  if (!holder) return { ...f, stub, preflight };

  // Keep the test process as the holder's parent so it can reap the child.
  // Open the WAL connection only after the pre-start database check passed.
  const waitForStart = [
    "umask 077",
    'printf "%s\\n" "$$" > "$1"',
    "i=0",
    'while [ ! -f "$2" ] && [ "$i" -lt 600 ]; do',
    "  sleep 0.05",
    "  i=$((i + 1))",
    "done",
    '[ -f "$2" ] || exit 1',
    "shift 2",
    'exec "$@"',
  ].join("\n");
  const { host, port } = managedListener;
  const child = spawn("sh", [
    "-c", waitForStart, "managed-verify", holder.pidFile, holder.startFile,
    "flock", "-xnF", f.ctx.lockPath, process.execPath, NETWORK_FIXTURE, "hold",
    holder.pidFile, f.dbPath, holder.readyFile, JSON.stringify([port]), host,
  ], { stdio: ["ignore", "ignore", "inherit"], detached: true });
  return { ...f, stub, preflight, holder: child };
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


function saveLedger(ctx, ledger) {
  fs.writeFileSync(ctx.stateFile, JSON.stringify(ledger, null, 2) + "\n", { mode: 0o600 });
}

// The test executable performs each real write up to the requested checkpoint.
function prepareSwitchState(scene, bArchive, bExtract, point = "switch-intent") {
  const child = runUpgrade(bExtract, bArchive, scene, [], { NEXCAB_FIXTURE_POINT: point });
  assert.equal(child.signal, "SIGKILL", "the interrupted upgrade missed " + point + ": " + combinedOutput(child));
  const ledger = readLedger(scene);
  const { opid, artifacts } = ledger;
  const dataDir = path.join(scene.home, "data");
  const stateDir = path.join(scene.prefix, "lib/nexcab-upgrade-state");
  const ctx = {
    prefix: scene.prefix, home: scene.home, programDir: scene.installDir, dataDir, dbPath: scene.dbPath,
    lockPath: scene.lockPath, configPath: scene.configPath, stateDir, stateFile: path.join(stateDir, ".upgrade-state.json"),
  };
  return {
    ctx, ledger,
    staging: { programStage: artifacts.program_stage, dbStage: artifacts.db_stage, configStage: artifacts.config_stage },
    oldProgram: ctx.programDir + ".old-" + opid,
    preDb: path.join(dataDir, ".nexcab-upgrade-" + opid + ".pre.sqlite"),
    preConfig: path.join(scene.home, ".nexcab-upgrade-" + opid + ".pre.toml"),
    workDir: bExtract,
  };
}


// --- B4: business state preservation and real-daemon post-upgrade checks ------

function freeTcpPort() {
  const result = run(process.execPath, [NETWORK_FIXTURE, "port"]);
  if (result.status !== 0) throw new Error(`freeTcpPort failed: ${result.stderr}`);
  return Number.parseInt(result.stdout.trim(), 10);
}


function tcpConnect(port, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: "127.0.0.1", port });
    const finish = (connected) => {
      socket.destroy();
      resolve(connected);
    };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("error", () => finish(false));
    socket.once("connect", () => finish(true));
  });
}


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
  const peer = "ab".repeat(32);
  const daemon = startDaemon(installDir, home, runtimeDir);
  try {
    const status = await waitForStatus(installDir, runtimeDir);
    if (status.status !== 0) throw new Error(`business scene daemon did not become ready: ${status.stderr}`);
    const invite = runInstalledCli(installDir, runtimeDir, ["node", "invite", "--mode", "mutual", "--ttl", "600"]);
    if (invite.status !== 0) throw new Error(`business invite failed: ${invite.stderr}`);
    const assigned = runInstalledCli(installDir, runtimeDir, ["node", "alias", peer, "Edge.Lan"]);
    if (assigned.status !== 0) throw new Error("business alias failed: " + assigned.stderr);
  } finally {
    await stopDaemon(daemon, lockPath);
  }
  const dbPath = path.join(home, "data", "nexcab.sqlite");
  const other = "cd".repeat(32);
  const grant = "ef".repeat(32);
  const entry = "fixed-entry";
  DB.seedBusinessState(dbPath, { peer, other, grant, entry, port: fixedPort });
  const before = {
    nodeId: dbSnapshot(dbPath).node_id,
    config: configDigest(path.join(home, "config.toml")),
    business: DB.businessState(dbPath, { peer, other }),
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
    "--archive", bArchive,
    "--expected-sha256", fileSha256(bArchive),
    "--prefix", scene.prefix,
    "--home", scene.home,
    service ? "--service" : "--no-service",
    "--json",
  ];
  return spawnOperation(bExtract, args, serviceUpgradeEnv(scene, runtimeDir, stub, envExtra));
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
  FIXTURE_NODE_ID,
  REPO_ROOT,
  ...native,
  saveLedger,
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
  waitChildExit,
  readFileIfExists,
  programLayout,
  WAL_WRITER,
  readMarker: DB.readMarker,
  parseShellCommand,
  withScene,
  makeSystemctlStub,
  writeOwnedUnit,
  serviceTestContext,
  holdInstanceLock,
  killHolder,
  makeVerifyFixture,
  stubVerificationDaemon,
  STUB_CLI_READY,
  STUB_DAEMON_EARLY_EXIT,
  STUB_CLI_NEVER_READY,
  makeTransientVerifyFixture,
  makeTransientPreflight,
  releaseStubLockHolder,
  cleanupVerifyRuntime,
  STUB_RESTORE_DAEMON_CLEAN,
  STUB_RESTORE_DAEMON_STUCK,
  repackWithManifestMutation,
  listenEphemeral,
  closeServer,
  listenOn,
  closedPort,
  makeSystemdVerifyFixture,
  stopTestDaemonPid,
  CRASH_SUCCESSOR_SPEC,
  prepareSwitchState,
  tcpConnect,
  businessState: DB.businessState,
  NETWORK_FIXTURE,
  setupBusinessScene,
  prepareActiveServiceScene,
  spawnServiceUpgradeChild,
};
