"use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const H = require("./upgrade.js");
const {
  backupMetadataMap,
} = require("./upgrade_evidence.js");
const {
  EXIT_OK,
  EXIT_REJECTED,
  EXIT_MANUAL,
  now,
  fail,
  copyFilePreservingMode,
  walkFiles,
  canonicalForCheck,
  pathsOverlap,
  resolveContext,
  leaseHint,
  checkWindowsAncestors,
  createPrivateDirectory,
  privateMode,
  fileDigestMap,
  sameDigestMaps,
  writeUpgradeGuard,
  removeUpgradeGuard,
  emit,
} = require("./upgrade_common.js");
const {
  acquireUpgradeLock,
  releaseUpgradeLock,
} = require("./upgrade_lock.js");
const {
  waitForReady,
  launchTransient,
  processExited,
  stopTransientDaemon,
  verifyRunningChecks,
} = require("./upgrade_service.js");

const { readBackup } = require("./upgrade_backup.js");

const RESTORE_MANUAL_MARKER = ".restore-manual.json";

function writeRestoreManualMarker(newHome, fields) {
  const markerPath = path.join(newHome, RESTORE_MANUAL_MARKER);
  const record = {
    at: now(),
    tool: H.TOOL,
    ...fields,
    manual_path: [
      `1. Do not start any daemon against ${fields.new_home} until the scene is understood.`,
      `2. Stop the leftover verification daemon against ${fields.new_home} manually; its instance lock is ${fields.lock_path} and its runtime directory is ${fields.runtime_dir}.`,
      `3. The preserved isolated new root is at ${fields.new_home} (program at ${fields.new_program_dir}); the current installation is untouched.`,
      `4. The consistent pre-upgrade backup is at ${fields.backup_dir}; its metadata.json records the source version and per-file digests.`,
      `5. After resolving the cause, remove the preserved scene (marker included) explicitly or re-run the restore.`,
    ].join("\n"),
  };
  try {
    fs.writeFileSync(markerPath, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
  } catch {
    // Best effort only; the EXIT_MANUAL message is the authoritative path.
  }
  return markerPath;
}

// Both --restore-prefix and --restore-home are mandatory for the only
// supported restore mode: building an isolated fresh root. The targets must
// be fresh paths that neither equal, contain, nor live inside the current
// prefix/home (and must not overlap each other).
function validateNewRootTargets(ctx, options, backupDir = null) {
  if (![options.restorePrefix, options.restoreHome].every((v) => typeof v === "string" && v.trim() && !v.includes("\0"))) {
    fail(
      EXIT_REJECTED,
      "restore-backup only supports an isolated new root: both --restore-prefix and --restore-home with fresh paths are required; the existing installation is not modified",
    );
  }
  const targetPrefix = (H.WINDOWS ? canonicalForCheck(options.restorePrefix) : path.resolve(options.restorePrefix));
  const targetHome = (H.WINDOWS ? canonicalForCheck(options.restoreHome) : path.resolve(options.restoreHome));
  const targets = [
    ["--restore-prefix", targetPrefix],
    ["--restore-home", targetHome],
  ];
  const protectedRoots = [
    ["prefix", ctx.prefix],
    ["home", ctx.home],
    ...(H.WINDOWS ? [["state", ctx.stateDir]] : []),
  ]
    .filter(([, value]) => Boolean(value))
    .map(([label, value]) => [label, canonicalForCheck(value)]);
  if (backupDir) {
    protectedRoots.push(["source backup", canonicalForCheck(backupDir)]);
  }
  for (const [flag, target] of targets) {
    const canonicalTarget = canonicalForCheck(target);
    if (canonicalTarget !== target || (H.WINDOWS ? /[\x00-\x1f]/.test(target) : /['\x00-\x1f]/.test(target))) fail(EXIT_REJECTED, `unsafe restore target: ${target}`);
    for (const [label, root] of protectedRoots) {
      if (pathsOverlap(canonicalTarget, root)) {
        fail(
          EXIT_REJECTED,
          `the ${flag} target must not equal, contain or live inside the ${label} (${root}): ${target}`,
        );
      }
    }
    if (fs.existsSync(target) || fs.lstatSync(target, { throwIfNoEntry: false }) !== undefined) {
      fail(EXIT_REJECTED, `the restore target already exists: ${target}`);
    }
  }
  if (pathsOverlap(canonicalForCheck(targetPrefix), canonicalForCheck(targetHome))) {
    fail(EXIT_REJECTED, `--restore-prefix and --restore-home must not overlap: ${targetPrefix}, ${targetHome}`);
  }
  return { targetPrefix, targetHome };
}

function ensureDir(dir, mode) {
  fs.mkdirSync(dir, { recursive: true, mode });
  try {
    fs.chmodSync(dir, mode);
  } catch {
    // Best effort for pre-existing parent directories.
  }
}

// Build the isolated root strictly from the file list published in
// metadata.json. Extra ordinary files present in the backup directory (for
// example an unlisted service/business file) are never copied; the copied
// set is re-verified against the metadata list before publication.
function buildIsolatedRoot(metadata, backupDir, tempPrefix, tempHome) {
  const metadataMap = backupMetadataMap(metadata);
  const programDir = H.WINDOWS ? tempPrefix : path.join(tempPrefix, H.PROGRAM_SUBDIR);
  ensureDir(path.join(tempPrefix, "lib"), 0o700);
  ensureDir(programDir, 0o700);
  ensureDir(path.join(programDir, "bin"), 0o755);
  ensureDir(path.join(programDir, "service"), 0o755);
  ensureDir(tempHome, 0o700);
  ensureDir(path.join(tempHome, "identity"), 0o700);
  ensureDir(path.join(tempHome, "services"), 0o700);
  ensureDir(path.join(tempHome, "data"), 0o700);

  for (const relative of metadataMap.keys()) {
    const destination = relative.startsWith("program/")
      ? path.join(programDir, relative.slice(8))
      : path.join(tempHome, relative.slice(5));
    ensureDir(path.dirname(destination), /^program\/(bin|service)\//.test(relative) ? 0o755 : 0o700);
    copyFilePreservingMode(path.join(backupDir, relative), destination);
  }
  // Re-walk both trees: only listed files with the recorded mode and digest.
  for (const [prefix, root] of [["program", programDir], ["home", tempHome]]) {
    for (const relative of walkFiles(root)) {
      const file = path.join(root, relative);
      const key = `${prefix}/${relative}`;
      const entry = metadataMap.get(key);
      if (!entry || H.fileSha256(file) !== entry.sha256 || privateMode(file) !== entry.mode) {
        fail(EXIT_REJECTED, `isolated restore file set mismatch for ${key}`);
      }
      metadataMap.delete(key);
    }
  }
  if (metadataMap.size) fail(EXIT_REJECTED, "isolated restore is missing files");
  return programDir;
}

function verifyIsolatedRoot(metadata, programDir, tempHome, backupDir, targetHome, targetPrefix) {
  const lockPath = path.join(tempHome, "data", "nexcab.lock");
  const configPath = path.join(tempHome, "config.toml");
  const runtimeDir = H.WINDOWS ? `nexcab-restore-${H.makeOpId()}` : fs.mkdtempSync(path.join(os.tmpdir(), "nx-rest-"));
  let child;
  if (H.WINDOWS) child = launchTransient(programDir, tempHome, runtimeDir);
  else {
    fs.chmodSync(runtimeDir, 0o700);
    child = spawn(path.join(programDir, "bin", "nexcabd"), ["--home", tempHome], {
      env: { ...process.env, XDG_RUNTIME_DIR: runtimeDir },
      stdio: "ignore",
    });
    child.on("error", () => {});
  }
  let verifyProblem = null;
  try {
    const status = waitForReady(programDir, runtimeDir, H.READY_TIMEOUT_MS, () => processExited(child), H.WINDOWS ? child : null);
    if (!status) {
      verifyProblem = "startup failed";
    } else {
      const config = H.configParse(configPath);
      verifyRunningChecks(
        { programDir, configPath },
        runtimeDir,
        status,
        { targetVersion: metadata.source_version, nodeId: metadata.node_id },
        metadata.db_user_version,
        { expectedPid: child.pid || 0, config, process: H.WINDOWS ? child : null },
      );
    }
  } catch (error) {
    verifyProblem = error.message;
  }
  const stop = stopTransientDaemon(child, { lockPath });
  if (H.WINDOWS && stop.confirmed && stop.code !== 0) verifyProblem ||= "verification daemon exited unsuccessfully";
  if (verifyProblem || !stop.confirmed) {
    const detail = [
      verifyProblem
        ? `the restored isolated root did not verify (${verifyProblem})`
        : "the restored isolated root verified",
      stop.confirmed
        ? "the verification daemon is confirmed stopped"
        : `the verification daemon stop is not confirmed (${stop.detail || "stop could not be confirmed"}); the service may still be running`,
      `the isolated build is preserved at ${tempHome} (program at ${programDir}) and the verification runtime at ${runtimeDir}; the current installation is untouched`,
      `manual recovery: stop any leftover daemon against ${tempHome} manually (instance lock ${lockPath}, runtime ${runtimeDir}); the preserved scene is recorded at ${path.join(tempHome, RESTORE_MANUAL_MARKER)}`,
    ].join("; ");
    writeRestoreManualMarker(tempHome, {
      backup_dir: backupDir,
      new_program_dir: programDir,
      new_home: tempHome,
      target_prefix: targetPrefix,
      target_home: targetHome,
      lock_path: lockPath,
      runtime_dir: runtimeDir,
      verified: verifyProblem === null,
      stop_confirmed: stop.confirmed,
      stop_detail: stop.detail || null,
      reason: detail,
    });
    fail(EXIT_MANUAL, detail);
  }
  return runtimeDir;
}

const RESTORE_PENDING_MARKER = ".nexcab-restore-pending";

const PY_RENAME_NOREPLACE = `
import ctypes, errno, os, sys
src = os.fsencode(sys.argv[1])
dst = os.fsencode(sys.argv[2])
AT_FDCWD = -100
RENAME_NOREPLACE = 1
libc = ctypes.CDLL(None, use_errno=True)
func = getattr(libc, "renameat2", None)
if func is not None:
    func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    func.restype = ctypes.c_int
    res = func(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)
else:
    import platform
    nr = {"x86_64": 316, "aarch64": 276, "armv7l": 382}.get(platform.machine())
    if nr is None:
        sys.stderr.write("renameat2 unavailable\\n")
        sys.exit(3)
    res = libc.syscall(nr, AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)
if res != 0:
    err = ctypes.get_errno()
    if err == errno.EEXIST:
        sys.stderr.write("EEXIST\\n")
        sys.exit(2)
    sys.stderr.write((os.strerror(err) or "rename error") + "\\n")
    sys.exit(1)
sys.exit(0)
`;

function renameNoReplace(source, destination) {
  if (H.WINDOWS) return H.publishRename(source, destination);
  const result = spawnSync("python3", ["-c", PY_RENAME_NOREPLACE, source, destination], {
    encoding: "utf8",
    timeout: 30000,
  });
  if (result.status === 0) return;
  const stderr = (result.stderr || result.error?.message || "").trim();
  const error = new Error(stderr || `atomic no-replace rename failed (${result.status})`);
  error.code = result.status === 2 || /EEXIST/i.test(stderr) ? "EEXIST" : "RENAME_FAILED";
  throw error;
}

function writePendingMarkers(tempPrefix, tempHome, fields) {
  const content = `${JSON.stringify({ at: now(), tool: H.TOOL, ...fields }, null, 2)}\n`;
  for (const root of [tempPrefix, tempHome]) {
    fs.writeFileSync(path.join(root, RESTORE_PENDING_MARKER), content, { mode: 0o600 });
  }
}

function removePendingMarkers(roots) {
  for (const root of roots) {
    const markerPath = path.join(root, RESTORE_PENDING_MARKER);
    try {
      fs.unlinkSync(markerPath);
    } catch {
      return markerPath;
    }
  }
  return null;
}

function restoreToNewRoot(ctx, options, backupDir, metadata) {
  const { targetPrefix, targetHome } = validateNewRootTargets(ctx, options, backupDir);
  const suffix = H.makeOpId();
  const tempPrefix = `${targetPrefix}.nexcab-restore-${suffix}`;
  const tempHome = `${targetHome}.nexcab-restore-${suffix}`;
  for (const temp of [tempPrefix, tempHome]) {
    if (fs.existsSync(temp) || fs.lstatSync(temp, { throwIfNoEntry: false }) !== undefined) {
      fail(EXIT_REJECTED, `the isolated build path already exists: ${temp}`);
    }
  }
  const parentPrefix = path.dirname(targetPrefix);
  const parentHome = path.dirname(targetHome);
  fs.mkdirSync(parentPrefix, { recursive: true, mode: 0o700 });
  fs.mkdirSync(parentHome, { recursive: true, mode: 0o700 });
  let programDir;
  try {
    createPrivateDirectory(tempPrefix);
    createPrivateDirectory(tempHome);
    programDir = buildIsolatedRoot(metadata, backupDir, tempPrefix, tempHome);
  } catch (error) {
    fail(
      EXIT_MANUAL,
      `the isolated restore build failed (${error.message}); the current installation is untouched; preserved paths (if any): ${tempPrefix}, ${tempHome}`,
    );
  }
  const recordLines = H.installRecordText(targetPrefix, targetHome, metadata.source_version);
  fs.writeFileSync(path.join(programDir, ".nexcab-install.env"), recordLines, { mode: 0o644 });
  fs.chmodSync(path.join(programDir, ".nexcab-install.env"), 0o644);

  const runtimeDir = verifyIsolatedRoot(metadata, programDir, tempHome, backupDir, targetHome, targetPrefix);
  if (H.WINDOWS) writeUpgradeGuard({ dataDir: path.join(tempHome, "data") });
  // Both pending trees carry an identifiable incomplete-publication marker
  // until BOTH no-replace renames have succeeded.
  writePendingMarkers(tempPrefix, tempHome, {
    opid: metadata.opid,
    backup_dir: backupDir,
    temp_prefix: tempPrefix,
    temp_home: tempHome,
    target_prefix: targetPrefix,
    target_home: targetHome,
  });
  for (const target of [targetPrefix, targetHome]) {
    if (fs.existsSync(target) || fs.lstatSync(target, { throwIfNoEntry: false }) !== undefined) {
      writeRestoreManualMarker(tempHome, {
        backup_dir: backupDir,
        new_program_dir: programDir,
        new_home: tempHome,
        target_prefix: targetPrefix,
        target_home: targetHome,
        lock_path: path.join(tempHome, "data", "nexcab.lock"),
        runtime_dir: runtimeDir,
        verified: true,
        stop_confirmed: true,
        pending_marker: RESTORE_PENDING_MARKER,
        reason: "the restore target appeared before the isolated root could be published",
      });
      fail(
        EXIT_MANUAL,
        `the restore target appeared before publication (${target}); atomic no-overwrite publication was not attempted; the isolated build is preserved (pending marker ${RESTORE_PENDING_MARKER}) at ${tempHome} / ${tempPrefix}; the current installation is untouched`,
      );
    }
  }
  const publishedRoots = H.WINDOWS ? [[tempPrefix, targetPrefix], [tempHome, targetHome]].map(([source, target]) => ({
    target,
    identity: fs.statSync(source, { bigint: true }),
    files: fileDigestMap(source),
  })) : [];
  try {
    renameNoReplace(tempHome, targetHome);
  } catch (error) {
    writeRestoreManualMarker(tempHome, {
      backup_dir: backupDir,
      new_program_dir: programDir,
      new_home: tempHome,
      target_prefix: targetPrefix,
      target_home: targetHome,
      lock_path: path.join(tempHome, "data", "nexcab.lock"),
      runtime_dir: runtimeDir,
      verified: true,
      stop_confirmed: true,
      pending_marker: RESTORE_PENDING_MARKER,
      reason: `publishing the isolated home failed (${error.code || "FAILED"}): ${error.message}`,
    });
    fail(
      EXIT_MANUAL,
      `the isolated restore home could not be published atomically (${error.code || "FAILED"}: ${error.message}); no target was overwritten; the isolated build is preserved (pending marker ${RESTORE_PENDING_MARKER}) at ${tempPrefix} / ${tempHome}; the current installation is untouched`,
    );
  }
  try {
    renameNoReplace(tempPrefix, targetPrefix);
  } catch (error) {
    // The published home is no longer private. Never move or write through
    // that path after a publication conflict. Both trees still carry pending.
    const preserved = `preserved paths: targetHome=${targetHome}, tempPrefix=${tempPrefix} (pending marker ${RESTORE_PENDING_MARKER})`;
    fail(
      EXIT_MANUAL,
      `the isolated restore prefix could not be published atomically (${error.code || "FAILED"}: ${error.message}); targetPrefix=${targetPrefix} was not overwritten; ${preserved}; the current installation is untouched`,
    );
  }
  for (const { target, identity, files } of publishedRoots) {
    const current = fs.lstatSync(target, { bigint: true });
    if (current.ino !== identity.ino || current.dev !== identity.dev || !current.isDirectory() ||
        canonicalForCheck(target) !== target || privateMode(target) !== "0700" ||
        !sameDigestMaps(files, fileDigestMap(target))) {
      fail(EXIT_MANUAL, `published Windows restore root changed before completion: ${target}`);
    }
    for (const name of Object.keys(files)) {
      if (privateMode(path.join(target, name)) !== "0600") fail(EXIT_MANUAL, `published Windows restore ACL changed: ${target}`);
    }
  }
  const leftoverMarker = removePendingMarkers([targetPrefix, targetHome]);
  if (leftoverMarker) {
    fail(
      EXIT_MANUAL,
      `the isolated restore root was published but the pending marker could not be removed (${leftoverMarker}); success is NOT reported; targetPrefix=${targetPrefix}, targetHome=${targetHome}; the current installation is untouched`,
    );
  }
  if (H.WINDOWS) removeUpgradeGuard({ dataDir: path.join(targetHome, "data") });
  else fs.rmSync(runtimeDir, { recursive: true, force: true });
  return emit(
    options,
    {
      tool: H.TOOL,
      mode: "restore-backup",
      message: `restored an isolated new root from ${backupDir}: program at ${H.WINDOWS ? targetPrefix : path.join(targetPrefix, H.PROGRAM_SUBDIR)}, home at ${targetHome}; the current installation is untouched; identity ${metadata.node_id} verified`,
    },
    EXIT_OK,
  );
}

function validateBackupLocation(ctx, backupDir) {
  const canonicalBackup = canonicalForCheck(backupDir);
  const stateRoots = [
    ["upgrade state directory", canonicalForCheck(ctx.stateDir)],
    ["upgrade lock file", canonicalForCheck(path.join(ctx.stateDir, H.UPGRADE_LOCK))],
  ];
  for (const [label, root] of stateRoots) {
    if (pathsOverlap(canonicalBackup, root)) {
      fail(
        EXIT_REJECTED,
        `the source backup directory must not equal, contain or live inside the ${label} (${root}): ${backupDir}`,
      );
    }
  }
  if (ctx.home) {
    const canonicalHome = canonicalForCheck(ctx.home);
    if (pathsOverlap(canonicalBackup, canonicalHome)) {
      fail(
        EXIT_REJECTED,
        `the source backup directory must not overlap the current home (${canonicalHome}): ${backupDir}`,
      );
    }
  }
  if (ctx.prefix) {
    const canonicalPrefix = canonicalForCheck(ctx.prefix);
    if (
      canonicalBackup === canonicalPrefix ||
      canonicalPrefix.startsWith(`${canonicalBackup}${path.sep}`)
    ) {
      fail(
        EXIT_REJECTED,
        `the source backup directory must not equal or contain the current prefix (${canonicalPrefix}): ${backupDir}`,
      );
    }
  }
}

function runRestoreBackup(options) {

  // New-root restore does not need the current program directory to exist:
  // it can run from a partial cutover scene or any current ledger state. The
  // backup is validated first and the current installation/ledger are kept
  // read-only.
  let ctx = H.WINDOWS ? leaseHint(options) : resolveContext(options, { requireInstall: false });
  const backupDir = (H.WINDOWS ? canonicalForCheck(options.restoreBackup) : path.resolve(options.restoreBackup));
  validateBackupLocation(ctx, backupDir);
  validateNewRootTargets(ctx, options, backupDir);
  if (!fs.existsSync(backupDir)) fail(EXIT_REJECTED, `backup directory not found: ${backupDir}`);
  let metadata;
  try {
    metadata = readBackup(backupDir);
  } catch (error) {
    fail(EXIT_REJECTED, `backup failed verification: ${error.message}`);
  }
  // An isolated new-root restore does not modify the current installation or
  // its ledger: it may be run from needs-manual or any other current state
  // without clearing the ledger or stopping/starting the current service.
  const lockRoots = [ctx];
  if (H.WINDOWS) {
    const { targetPrefix } = validateNewRootTargets(ctx, options, backupDir);
    const stateDir = `${targetPrefix}.${H.STATE_DIR_NAME}`;
    for (const root of [ctx.prefix, ctx.home, ctx.stateDir, backupDir, options.restoreHome]) {
      if (root && pathsOverlap(canonicalForCheck(stateDir), canonicalForCheck(root))) fail(EXIT_REJECTED, "restore lock overlaps a protected path");
    }
    lockRoots.push({ stateDir });
    lockRoots.sort((left, right) => left.stateDir.toUpperCase().localeCompare(right.stateDir.toUpperCase()));
  }
  const leases = [];
  try {
    for (const root of lockRoots) leases.push(acquireUpgradeLock(root));
    if (H.WINDOWS) {
      ctx = resolveContext(options, { requireInstall: false });
      validateBackupLocation(ctx, backupDir);
      for (const location of [backupDir, options.restorePrefix, options.restoreHome]) checkWindowsAncestors(path.resolve(location));
      const { targetPrefix } = validateNewRootTargets(ctx, options, backupDir);
      if (ctx.home && pathsOverlap(canonicalForCheck(`${targetPrefix}.${H.STATE_DIR_NAME}`), canonicalForCheck(ctx.home))) {
        fail(EXIT_REJECTED, "the restore lease overlaps the current installed home");
      }
      metadata = readBackup(backupDir);
    }
    return restoreToNewRoot(ctx, options, backupDir, metadata);
  } finally {
    while (leases.length) releaseUpgradeLock(leases.pop());
  }
}

module.exports = { runRestoreBackup, restoreToNewRoot };
