"use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const H = require("./upgrade.js");

const EXIT_OK = H.EXIT_OK;

const EXIT_INTERNAL = H.EXIT_INTERNAL;

const EXIT_REJECTED = H.EXIT_REJECTED;

const EXIT_BLOCKED = H.EXIT_BLOCKED;

const EXIT_MANUAL = H.EXIT_MANUAL;

function now() {
  return new Date().toISOString();
}

// Bounded polling for service and process state.
function syncWait(milliseconds) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

const fail = H.fail;

// --- filesystem helpers ----------------------------------------------------

const WINDOWS_ACL_SCRIPT = `
$ErrorActionPreference = 'Stop'
$target = $env:NEXCAB_UPGRADE_ACL_PATH
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User
if ($env:NEXCAB_UPGRADE_ACL_CREATE -eq '1') {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class NexCabPrivateDirectory
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        public bool Inherit;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateDirectory(string path, ref SecurityAttributes attributes);

    public static int Create(string path, byte[] descriptor)
    {
        GCHandle pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                Descriptor = pinned.AddrOfPinnedObject()
            };
            return CreateDirectory(path, ref attributes) ? 0 : Marshal.GetLastWin32Error();
        }
        finally { pinned.Free(); }
    }
}
'@
    $code = [NexCabPrivateDirectory]::Create($target, $acl.GetSecurityDescriptorBinaryForm())
    if ($code -eq 183) { exit 17 }
    if ($code -ne 0) { throw "CreateDirectoryW failed ($code)" }
}
$item = Get-Item -LiteralPath $target -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'reparse point' }
$descriptor = Get-Acl -LiteralPath $target
$owner = $descriptor.GetOwner([Security.Principal.SecurityIdentifier]).Value
$trusted = @($sid.Value, 'S-1-5-18', 'S-1-5-32-544')
# Existing elevated installations may use the token's default Administrators owner.
$legacyOwner = $env:NEXCAB_UPGRADE_ACL_CREATE -ne '1' -and
    $owner -eq 'S-1-5-32-544' -and $owner -eq $identity.Owner.Value
if ($owner -ne $sid.Value -and -not $legacyOwner) { throw 'unexpected file owner' }
$rules = $descriptor.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
$hasOwner = $false
foreach ($rule in $rules) {
    if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) {
        if ($rule.AccessControlType -eq 'Allow' -and $trusted -notcontains $rule.IdentityReference.Value) { throw 'untrusted inherited ACL grant' }
        continue
    }
    if ($rule.AccessControlType -eq 'Allow') {
        if ($trusted -notcontains $rule.IdentityReference.Value) { throw 'untrusted ACL grant' }
        if ($rule.IdentityReference.Value -eq $sid.Value) { $hasOwner = $true }
    }
}
if (!$hasOwner) { throw 'missing ACL owner access' }
if ($item.PSIsContainer) { '0700' } else { '0600' }
`;

function checkWindowsAncestors(location) {
  if (!H.WINDOWS) return;
  const helper = path.join(__dirname, "..", "common.ps1");
  const script = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; try { . $env:NEXCAB_UPGRADE_COMMON; Assert-NexcabCanonicalWindowsPath $env:NEXCAB_UPGRADE_ACL_PATH } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }`;
  const { spawnSync } = require("node:child_process");
  const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(script, "utf16le").toString("base64")], {
    env: { ...process.env, NEXCAB_UPGRADE_COMMON: helper, NEXCAB_UPGRADE_ACL_PATH: location },
    encoding: "utf8", timeout: 15000,
  });
  if (result.status !== 0) fail(EXIT_REJECTED, `unsafe Windows ancestor for ${location}: ${result.stderr?.trim().slice(0, 350) || "inspection failed"}`);
}

function windowsPrivateMode(location, create = false) {
  const { spawnSync } = require("node:child_process");
  const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(WINDOWS_ACL_SCRIPT, "utf16le").toString("base64")], {
    env: { ...process.env, NEXCAB_UPGRADE_ACL_PATH: location, NEXCAB_UPGRADE_ACL_CREATE: create ? "1" : "0" },
    encoding: "utf8", timeout: 15000,
  });
  if (result.status === 17) throw Object.assign(new Error(`directory already exists: ${location}`), { code: "EEXIST" });
  if (result.status !== 0) fail(EXIT_REJECTED, `cannot verify private Windows ACL: ${location}`);
  return result.stdout.trim();
}

function privateMode(location) {
  return H.WINDOWS ? windowsPrivateMode(location) : (fs.lstatSync(location).mode & 0o7777).toString(8).padStart(4, "0");
}

function createPrivateDirectory(directory) {
  if (H.WINDOWS) {
    checkWindowsAncestors(directory);
    if (fs.lstatSync(directory, { throwIfNoEntry: false })) {
      throw Object.assign(new Error(`directory already exists: ${directory}`), { code: "EEXIST" });
    }
    windowsPrivateMode(directory, true);
    checkWindowsAncestors(directory);
  } else fs.mkdirSync(directory, { mode: 0o700 });
}

function ensurePrivateDirectory(directory) {
  if (H.WINDOWS) {
    checkWindowsAncestors(directory);
    if (fs.lstatSync(directory, { throwIfNoEntry: false })) {
      if (privateMode(directory) !== "0700") fail(EXIT_REJECTED, `not a private directory: ${directory}`);
    } else {
      fs.mkdirSync(path.dirname(directory), { recursive: true });
      createPrivateDirectory(directory);
    }
    return;
  }
  if (fs.existsSync(directory)) {
    const stats = fs.lstatSync(directory);
    if (stats.isSymbolicLink()) fail(EXIT_REJECTED, `refusing a symlinked directory: ${directory}`);
    if (!stats.isDirectory()) fail(EXIT_REJECTED, `not a directory: ${directory}`);
    fs.chmodSync(directory, 0o700);
    return;
  }
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  fs.chmodSync(directory, 0o700);
}

function copyFilePreservingMode(source, destination) {
  const stats = fs.lstatSync(source);
  if (!stats.isFile()) fail(EXIT_INTERNAL, `not a regular file: ${source}`);
  fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
  if (H.WINDOWS) return parseInt(privateMode(destination), 8);
  const mode = stats.mode & 0o7777;
  fs.chmodSync(destination, mode);
  return mode;
}

function walkFiles(root) {
  if (!fs.lstatSync(root).isDirectory()) fail(EXIT_REJECTED, `unsafe directory: ${root}`);
  const result = [];
  const stack = [""];
  while (stack.length > 0) {
    const relative = stack.pop();
    const full = path.join(root, relative);
    for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        stack.push(child);
      } else if (entry.isFile()) {
        result.push(child);
      } else {
        fail(EXIT_INTERNAL, `unexpected non-regular file in tree: ${child}`);
      }
    }
  }
  return result.sort();
}

function copyTree(source, destination) {
  const records = [];
  for (const relative of walkFiles(source)) {
    const target = path.join(destination, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const mode = copyFilePreservingMode(path.join(source, relative), target);
    records.push({
      path: relative,
      sha256: H.fileSha256(target),
      size: fs.statSync(target).size,
      mode: mode.toString(8).padStart(4, "0"),
    });
  }
  return records;
}

function directorySizeBytes(directory) {
  let total = 0;
  for (const relative of walkFiles(directory)) {
    total += fs.statSync(path.join(directory, relative)).size;
  }
  return total;
}

function fileDigestMap(root) {
  if (!root || !fs.existsSync(root)) return null;
  const result = Object.create(null);
  for (const relative of walkFiles(root)) {
    result[relative] = H.fileSha256(path.join(root, relative));
  }
  return result;
}

function sameDigestMaps(left, right) {
  if (!left || !right) return false;
  const leftKeys = Object.keys(left).sort();
  const rightKeys = Object.keys(right).sort();
  if (leftKeys.length !== rightKeys.length) return false;
  for (let index = 0; index < leftKeys.length; index += 1) {
    if (leftKeys[index] !== rightKeys[index]) return false;
    if (left[leftKeys[index]] !== right[rightKeys[index]]) return false;
  }
  return true;
}

function archiveLedgerHistory(ctx, ledger) {
  if (!ledger || !fs.existsSync(ctx.stateFile)) return null;
  const historyDir = path.join(ctx.stateDir, "history");
  ensurePrivateDirectory(historyDir);
  const rawStamp = String(ledger.updated_at || ledger.created_at || now()).replace(/[^0-9A-Za-z]/g, "");
  const base = `${ledger.opid || "operation"}-${rawStamp}`;
  let archivePath = path.join(historyDir, `${base}.json`);
  let suffix = 1;
  while (fs.existsSync(archivePath)) {
    archivePath = path.join(historyDir, `${base}-${suffix}.json`);
    suffix += 1;
  }
  fs.copyFileSync(ctx.stateFile, archivePath, fs.constants.COPYFILE_EXCL);
  try {
    const dirFd = fs.openSync(historyDir, "r");
    try {
      fs.fsyncSync(dirFd);
    } finally {
      fs.closeSync(dirFd);
    }
  } catch {
    // Directory fsync is best effort after the atomic rename.
  }
  return archivePath;
}

function readJsonFile(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

// Resolve a path for containment checks: resolve the deepest existing
// ancestor through symlinks and append the remaining components. This keeps
// the preflight rejection of protected backup locations effective even when a
// parent directory is a symlink into the home/program/state tree.
function canonicalForCheck(target) {
  if (H.WINDOWS) {
    try {
      return require("./upgrade_windows.js").windowsPlatform().canonical(target);
    } catch (error) {
      fail(EXIT_REJECTED, error.message);
    }
  }
  let current = path.resolve(target);
  const suffix = [];
  while (fs.lstatSync(current, { throwIfNoEntry: false }) === undefined) {
    const parent = path.dirname(current);
    if (parent === current) break;
    suffix.unshift(path.basename(current));
    current = parent;
  }
  let base;
  try {
    base = fs.realpathSync(current);
  } catch {
    fail(EXIT_REJECTED, `cannot resolve path: ${current}`);
  }
  return suffix.length > 0 ? path.join(base, ...suffix) : base;
}

function pathsOverlap(left, right) {
  if (!left || !right) return false;
  if (H.WINDOWS) {
    left = left.toUpperCase();
    right = right.toUpperCase();
  }
  return left === right || left.startsWith(`${right}${path.sep}`) || right.startsWith(`${left}${path.sep}`);
}

function verifyBackupDestination(ctx, backupDir) {
  const canonicalBackup = canonicalForCheck(backupDir);
  const protectedDirs = [
    ["home", canonicalForCheck(ctx.home)],
    ...(H.WINDOWS
      ? [["program", canonicalForCheck(ctx.programDir)], ["state", canonicalForCheck(ctx.stateDir)]]
      : [["prefix-lib", canonicalForCheck(path.join(ctx.prefix, "lib"))]]),
  ];
  for (const [label, protectedPath] of protectedDirs) {
    if (pathsOverlap(canonicalBackup, protectedPath)) {
      return {
        ok: false,
        path: canonicalBackup,
        detail: `the backup directory must not overlap the ${label} (${protectedPath}): ${canonicalBackup}`,
      };
    }
  }
  return { ok: true, path: canonicalBackup };
}

// Pure space-budget evaluation so the operational rule can be unit-tested
// with injected numbers (no production switch, no near-full device needed).
function evaluateSpaceBudget(volumes, headroom) {
  const budgets = new Map();
  for (const { name, dev, bytes, free } of volumes) {
    const budget = budgets.get(dev) || { name: `space-${name}`, need: headroom, free };
    budget.need += bytes;
    budget.free = Math.min(free, budget.free);
    budgets.set(dev, budget);
  }
  return Array.from(budgets.values(), ({ name, need, free }) => ({
    name, need, free, ok: free >= need, detail: `${name}: need ${need}, free ${free}`,
  }));
}

// --- context resolution -----------------------------------------------------

function leaseHint(options) {
  const homeEnv = (H.WINDOWS ? process.env.USERPROFILE : process.env.HOME) || "";
  if (!homeEnv) fail(EXIT_INTERNAL, "HOME is not set");
  const defaultPrefix = H.WINDOWS
    ? path.join(process.env.LOCALAPPDATA || path.join(homeEnv, "AppData", "Local"), "Programs", "nexcab")
    : path.join(homeEnv, ".local");
  const prefix = H.WINDOWS ? canonicalForCheck(options.prefix || defaultPrefix) : path.resolve(options.prefix || defaultPrefix);
  if (!H.WINDOWS && !prefix.startsWith(`${homeEnv}${path.sep}`) && prefix !== homeEnv) {
    fail(EXIT_REJECTED, `prefix must live inside the user home directory: ${prefix}`);
  }
  const programDir = H.WINDOWS ? prefix : path.join(prefix, H.PROGRAM_SUBDIR);
  const recordPath = path.join(programDir, ".nexcab-install.env");
  const stateDir = H.WINDOWS ? `${prefix}.${H.STATE_DIR_NAME}` : path.join(prefix, "lib", H.STATE_DIR_NAME);
  const stateFile = path.join(stateDir, H.STATE_FILE);
  for (const dir of [prefix, programDir, stateDir]) {
    if (canonicalForCheck(dir) !== dir) fail(EXIT_REJECTED, `unsafe installation path: ${dir}`);
  }
  return { homeEnv, prefix, programDir, recordPath, stateDir, stateFile };
}

function resolveContext(options, { requireInstall = true } = {}) {
  const { homeEnv, prefix, programDir, recordPath, stateDir, stateFile } = leaseHint(options);
  checkWindowsAncestors(programDir);
  const recordExists = fs.lstatSync(recordPath, { throwIfNoEntry: false })?.isFile();
  if (requireInstall && (!fs.existsSync(programDir) || !recordExists)) {
    fail(
      EXIT_REJECTED,
      `no nexcab installation with an install record at ${programDir}; nothing to upgrade`,
    );
  }
  // Read the install record whenever it exists, including status/recover
  // (best effort): it is the authoritative source of the home path and the
  // installed version. A corrupt record only hard-fails when an upgrade is
  // actually requested.
  let record = null;
  if (recordExists) {
    try {
      record = H.parseInstallRecord(recordPath);
    } catch (error) {
      if (requireInstall) throw error;
      record = null;
    }
  }
  let home = null;
  if (record) {
    home = H.WINDOWS ? canonicalForCheck(record.HOME) : path.resolve(record.HOME);
    if (options.home && (H.WINDOWS ? canonicalForCheck(options.home) : path.resolve(options.home)) !== home) {
      fail(
        EXIT_REJECTED,
        `--home (${options.home}) does not match the install record home (${home}); the record and the service unit are authoritative`,
      );
    }
  } else {
    const ledger = loadLedger({ stateFile });
    if (ledger && typeof ledger.home === "string" && path.isAbsolute(ledger.home)) {
      home = H.WINDOWS ? canonicalForCheck(ledger.home) : path.resolve(ledger.home);
    }
    if (!home && options.home) {
      home = H.WINDOWS ? canonicalForCheck(options.home) : path.resolve(options.home);
    }
    if (home && options.home && (H.WINDOWS ? canonicalForCheck(options.home) : path.resolve(options.home)) !== home) {
      fail(
        EXIT_REJECTED,
        `--home (${options.home}) does not match the home recorded for this installation (${home}); the ledger is authoritative`,
      );
    }
  }
  if (home && (canonicalForCheck(home) !== home || canonicalForCheck(path.join(home, "data")) !== path.join(home, "data") ||
      (H.WINDOWS
        ? pathsOverlap(home, programDir) || pathsOverlap(home, stateDir)
        : !home.startsWith(`${homeEnv}${path.sep}`) || pathsOverlap(home, path.join(prefix, "lib")) || /['\x00-\x1f]/.test(home + prefix)))) {
    fail(EXIT_REJECTED, "unsafe or overlapping installation roots");
  }
  if (home) checkWindowsAncestors(home);
  const configHome = process.env.XDG_CONFIG_HOME || path.join(homeEnv, ".config");
  const unitPath = H.WINDOWS ? "NexCabDaemon" : path.join(configHome, "systemd", "user", "nexcab.service");
  const configPath = home ? path.join(home, "config.toml") : null;
  const dataDir = home ? path.join(home, "data") : null;
  const dbPath = dataDir ? path.join(dataDir, "nexcab.sqlite") : null;
  const lockPath = dataDir ? path.join(dataDir, "nexcab.lock") : null;
  const identityKeyPath = home ? path.join(home, "identity", "node_key") : null;
  return {
    options,
    homeEnv,
    prefix,
    programDir,
    recordPath,
    record,
    home,
    unitPath,
    configPath,
    dataDir,
    dbPath,
    lockPath,
    identityKeyPath,
    stateDir,
    stateFile,
  };
}

// --- ledger ------------------------------------------------------------------

function loadLedger(ctx) {
  try {
    const stat = fs.lstatSync(ctx.stateFile, { throwIfNoEntry: false });
    if (!stat) return null;
    if (!stat.isFile()) return undefined;
    const ledger = readJsonFile(ctx.stateFile);
    if (!ledger || typeof ledger.opid !== "string" || !/^[a-zA-Z0-9_-]+$/.test(ledger.opid) ||
        ledger.tool !== H.TOOL || !ledger.steps || !ledger.artifacts || !ledger.source || !ledger.target ||
        typeof ledger.phase !== "string" || (ctx.prefix && ledger.prefix !== ctx.prefix) ||
        (ctx.home && ledger.home !== ctx.home) || !path.isAbsolute(ledger.home) ||
        (ledger.phase === "completed" && !H.STEP_NAMES.every((name) => stepDone(ledger, name)))) return undefined;
    return ledger;
  } catch {
    return undefined; // corrupt marker
  }
}

function saveLedger(ctx, ledger) {
  ledger.updated_at = now();
  ensurePrivateDirectory(path.dirname(ctx.stateFile));
  H.atomicWriteJson(ctx.stateFile, ledger);
}

function newLedger(ctx, fields) {
  return {
    opid: fields.opid,
    tool: H.TOOL,
    phase: "in-progress",
    created_at: now(),
    updated_at: now(),
    prefix: ctx.prefix,
    home: ctx.home,
    source: fields.source,
    target: fields.target,
    service: fields.service,
    backup_dir: fields.backupDir,
    artifacts: {},
    steps: {},
    service_policy: ctx.options.service !== false,
    failure: null,
  };
}

function upgradeGuardPath(ctx) {
  if (!ctx || !ctx.dataDir) {
    fail(EXIT_INTERNAL, "the node home data directory is unknown; refusing to locate the upgrade guard");
  }
  return path.join(ctx.dataDir, H.UPGRADE_GUARD);
}

function writeUpgradeGuard(ctx) {
  const guardPath = upgradeGuardPath(ctx);
  const content = "NexCab upgrade/switch incomplete; do not start the daemon; follow the manual recovery path\n";
  let fd;
  try {
    fd = fs.openSync(guardPath, "wx", 0o600);
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
  return guardPath;
}

function removeUpgradeGuard(ctx) {
  const guard = upgradeGuardPath(ctx);
  if (!fs.lstatSync(guard, { throwIfNoEntry: false })?.isFile()) fail(EXIT_MANUAL, `missing or unsafe upgrade guard: ${guard}`);
  fs.unlinkSync(guard);
}

function stepIntent(ctx, ledger, name) {
  ledger.steps[name] = { intent_at: now() };
  saveLedger(ctx, ledger);
}

function stepResult(ctx, ledger, name, outcome, detail) {
  const step = ledger.steps[name] || { intent_at: now() };
  step.result_at = now();
  step.outcome = outcome;
  if (detail) step.detail = String(detail).slice(0, 500);
  ledger.steps[name] = step;
  saveLedger(ctx, ledger);
}

function stepDone(ledger, name) {
  const step = ledger.steps[name];
  return Boolean(step?.intent_at && step.result_at && (step.outcome === "ok" || (name === "migrated" && step.outcome === "skipped")));
}

function markNeedsManual(ctx, ledger, step, reason) {
  ledger.phase = "needs-manual";
  ledger.failure = {
    at: now(),
    step,
    reason,
    manual_path: manualRecoveryPath(ctx, ledger),
  };
  saveLedger(ctx, ledger);
}

function suggestedRestoreTargets(ctx, opid, backupDir = null) {
  const roots = [ctx.prefix, ctx.home]
    .filter((value) => typeof value === "string" && value)
    .map((value) => canonicalForCheck(value));
  if (typeof backupDir === "string" && backupDir && backupDir !== "(unknown)") {
    roots.push(canonicalForCheck(backupDir));
  }
  const bases = [];
  if (ctx.homeEnv) bases.push(path.join(ctx.homeEnv, `nexcab-restore-${opid}`));
  bases.push(path.join(os.tmpdir(), `nexcab-restore-${opid}`));
  for (const base of bases) {
    for (let attempt = 1; attempt <= 50; attempt += 1) {
      const root = attempt === 1 ? base : `${base}-${attempt}`;
      const targetPrefix = path.join(root, "prefix");
      const targetHome = path.join(root, "home");
      if (pathsOverlap(canonicalForCheck(targetPrefix), canonicalForCheck(targetHome))) continue;
      let usable = true;
      for (const target of [targetPrefix, targetHome]) {
        if (fs.existsSync(target) || fs.lstatSync(target, { throwIfNoEntry: false }) !== undefined) {
          usable = false;
          break;
        }
        const canonical = canonicalForCheck(target);
        if (roots.some((rootPath) => pathsOverlap(canonical, rootPath))) {
          usable = false;
          break;
        }
      }
      if (usable) return { targetPrefix, targetHome };
    }
  }
  return {
    targetPrefix: path.join(os.tmpdir(), `nexcab-restore-${opid}-prefix`),
    targetHome: path.join(os.tmpdir(), `nexcab-restore-${opid}-home`),
  };
}

function shellQuote(value) {
  if (H.WINDOWS) return `'${String(value).replace(/'/g, "''")}'`;
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function manualRecoveryPath(ctx, ledger) {
  const backupDir = ledger.backup_dir || "(unknown)";
  const targets = suggestedRestoreTargets(ctx, ledger.opid || "manual", backupDir);
  return [
    `1. Do not start any daemon against ${ctx.home} until the scene is understood.`,
    `2. Check ${backupDir} for a complete backup; never use an incomplete or unverified backup.`,
    `3. The interrupted operation ledger is at ${ctx.stateFile}.`,
    `4. From the extracted target package directory, to restore into a fresh isolated root (never over the current installation, without modifying or clearing the current ledger or installation): ${H.WINDOWS ? "& .\\upgrade.ps1" : "./upgrade.sh"} --restore-backup ${shellQuote(backupDir)} --prefix ${shellQuote(ctx.prefix)} --home ${shellQuote(ctx.home)} --restore-prefix ${shellQuote(targets.targetPrefix)} --restore-home ${shellQuote(targets.targetHome)}`,
    `5. Preserved operation artifacts (old program, pre-cutover copies, staging and backup) are left for explicit operator cleanup after inspection.`,
  ].join("\n");
}

// Describe the current service/lock state without claiming a stop that was
// not confirmed: an independently running service is reported as still
// running and its stop is not confirmed.
function serviceStopStateNote(ctx) {
  if (!ctx || !ctx.lockPath) return "the service stop is not confirmed";
  let lockState = "unavailable";
  try {
    lockState = H.probeInstanceLock(ctx.lockPath);
  } catch {
    lockState = "unavailable";
  }
  let active = "unknown";
  let systemctl = false;
  try {
    if (H.systemctlAvailable()) {
      systemctl = true;
      active = (H.systemctlState("nexcab.service") || {}).active || "unknown";
    }
  } catch {
    active = "unknown";
  }
  const runningStates = new Set(["active", "activating", "deactivating", "reloading"]);
  if (lockState === "held" || runningStates.has(active)) {
    return "the service remains running and its stop is not confirmed";
  }
  if (lockState === "free" && systemctl && (active === "inactive" || active === "failed")) {
    return "the service is confirmed stopped (instance lock free and unit inactive)";
  }
  return "the service stop is not confirmed";
}

// --- output ---------------------------------------------------------------------------

function emit(options, report, exitCode) {
  if (options.json) {
    report.exit_class = exitCode;
    console.log(JSON.stringify(report, null, 2));
  } else {
    if (report.message) console.log(`${H.TOOL}: ${report.message}`);
    if (report.checks) {
      for (const check of report.checks) {
        if (check.status !== "ok") {
          console.log(`  ${check.status}: ${check.name}: ${check.detail}`);
        }
      }
    }
  }
  return exitCode;
}

module.exports = {
  EXIT_OK,
  EXIT_INTERNAL,
  EXIT_REJECTED,
  EXIT_BLOCKED,
  EXIT_MANUAL,
  now,
  syncWait,
  fail,
  ensurePrivateDirectory,
  createPrivateDirectory,
  privateMode,
  checkWindowsAncestors,
  copyFilePreservingMode,
  walkFiles,
  copyTree,
  directorySizeBytes,
  fileDigestMap,
  sameDigestMaps,
  archiveLedgerHistory,
  readJsonFile,
  canonicalForCheck,
  pathsOverlap,
  verifyBackupDestination,
  evaluateSpaceBudget,
  resolveContext,
  leaseHint,
  writeUpgradeGuard,
  removeUpgradeGuard,
  loadLedger,
  saveLedger,
  newLedger,
  stepIntent,
  stepResult,
  stepDone,
  markNeedsManual,
  manualRecoveryPath,
  serviceStopStateNote,
  emit,
};
