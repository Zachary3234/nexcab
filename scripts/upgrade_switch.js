"use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const H = require("./upgrade.js");
const {
  checkMigrationSourceBaseline,
  migrationDbCompanionProblem,
  DB_SIDECARS,
} = require("./upgrade_evidence.js");
const { verifyBackupTree } = require("./upgrade_backup.js");
const {
  PROGRAM_FILES,
  stagingPaths,
  validateMigratedStaging,
} = require("./upgrade_stage.js");
const {
  launchTransient,
  isManaged,
  windowsService,
  unitControllable,
  resolveUserRuntimeDir,
  waitForReady,
  processExited,
  stopTransientDaemon,
  stopUserService,
  verifyRunningChecks,
} = require("./upgrade_service.js");
const {
  EXIT_MANUAL,
  now,
  syncWait,
  fail,
  fileDigestMap,
  sameDigestMaps,
  saveLedger,
  stepResult,
  markNeedsManual,
  writeUpgradeGuard,
  removeUpgradeGuard,
  privateMode,
  checkWindowsAncestors,
} = require("./upgrade_common.js");

// --- cutover ---------------------------------------------------------------------

function modeStringOf(filePath) {
  return privateMode(filePath);
}

function refuseStagedInputs(ctx, ledger, step, reason) {
  const detail = `${step === "prepared" ? "prepared staging evidence is invalid" : "refusing the switch"}: ${reason}; the original installation and staged evidence are preserved for manual recovery`;
  markNeedsManual(ctx, ledger, step, detail);
  fail(EXIT_MANUAL, detail);
}

// Before any cutover rename, re-prove inside the held instance lock that the
// staged inputs actually about to be consumed are exactly the evidence the
// ledger recorded. A staged database/program/config changed after its step
// result was recorded, a same-format source database change, or a companion
// file refuses the switch with manual recovery and leaves every original and
// staged file untouched.
function verifyStagedInputs(ctx, ledger, preflight, staging, bpkg, options = {}) {
  const preparedMode = options.prepared === true;
  const failInput = (reason) => refuseStagedInputs(ctx, ledger, preparedMode ? "prepared" : "switched", reason);
  if (!ledger.target || typeof ledger.target !== "object") {
    failInput("the operation ledger has no target record");
  }
  if (!bpkg || !bpkg.manifest || !Array.isArray(bpkg.manifest.files)) {
    failInput("the target package manifest is unavailable for staged input verification");
  }
  if (bpkg.manifest.version !== ledger.target.version) {
    failInput("the target package version does not match the operation ledger");
  }
  const declaration = preflight && preflight.upgradeDeclaration;
  const migration = Boolean(declaration && declaration.migration);

  const expected = stagingPaths(ctx, ledger.opid);
  const wantsTransform = Boolean(declaration?.config?.transform);
  if (staging.programStage !== expected.programStage || staging.dbStage !== expected.dbStage ||
      ledger.artifacts.program_stage !== expected.programStage || ledger.artifacts.db_stage !== expected.dbStage ||
      ledger.artifacts.config_stage !== (wantsTransform ? expected.configStage : undefined)) {
    failInput("staging paths do not belong to this operation");
  }
  if (!preparedMode) {
    const companionProblem = migrationDbCompanionProblem(ctx);
    if (companionProblem) failInput(companionProblem);
    const baselineProblem = checkMigrationSourceBaseline(ctx.dbPath, ledger, "the live database");
    if (baselineProblem) failInput(baselineProblem);
  }

  // Staged program tree: exact file set, package digests, modes and version.
  const programStage = staging.programStage;
  if (
    !programStage ||
    !fs.existsSync(programStage) ||
    fs.lstatSync(programStage).isSymbolicLink() ||
    !fs.statSync(programStage).isDirectory()
  ) {
    failInput("the staged program directory is missing or unsafe");
  }
  if (!ledger.target.program_files) {
    failInput("the ledger has no recorded staged program digest map");
  }
  const hashes = fileDigestMap(programStage);
  if (!sameDigestMaps(hashes, ledger.target.program_files) || Object.keys(hashes).length !== PROGRAM_FILES.length + 1 + (H.WINDOWS && preflight.service.ownership === "owned" ? 1 : 0)) {
    failInput("the staged program files do not match the recorded staged program digest map");
  }
  if (H.WINDOWS && preflight.service.ownership === "owned" && (!hashes["NexCabService.exe"] ||
      modeStringOf(path.join(programStage, "NexCabService.exe")) !== "0600")) {
    failInput("the verified Windows service wrapper is missing or unsafe");
  }
  const manifestMap = new Map(bpkg.manifest.files.map((entry) => [entry.path, entry]));
  for (const [stagedRelative, packageRelative] of PROGRAM_FILES) {
    const stagedPath = path.join(programStage, stagedRelative);
    if (!fs.existsSync(stagedPath) || fs.lstatSync(stagedPath).isSymbolicLink() || !fs.statSync(stagedPath).isFile()) {
      failInput(`staged program file ${stagedRelative} is missing or unsafe`);
    }
    let expectedSha;
    let expectedMode;
    if (packageRelative === "manifest.json") {
      // manifest.json is covered by SHA256SUMS but cannot list its own digest.
      const packageManifest = path.join(bpkg.dir, "manifest.json");
      if (!fs.existsSync(packageManifest)) {
        failInput("the target package manifest.json is missing");
      }
      expectedSha = H.fileSha256(packageManifest);
      expectedMode = modeStringOf(packageManifest);
    } else {
      const entry = manifestMap.get(packageRelative);
      if (!entry) failInput(`the target package manifest is missing ${packageRelative}`);
      expectedSha = entry.sha256;
      expectedMode = stagedRelative.startsWith("bin/") || stagedRelative.startsWith("service/")
        ? "0755"
        : entry.mode;
    }
    if (hashes[stagedRelative] !== expectedSha) {
      failInput(`staged program file ${stagedRelative} digest does not match the target package`);
    }
    if (modeStringOf(stagedPath) !== (H.WINDOWS ? "0600" : expectedMode)) {
      failInput(`staged program file ${stagedRelative} mode ${modeStringOf(stagedPath)} does not match expected ${expectedMode}`);
    }
  }
  const stagedRecordPath = path.join(programStage, ".nexcab-install.env");
  if (modeStringOf(stagedRecordPath) !== (H.WINDOWS ? "0600" : "0644")) {
    failInput("the staged program install record mode does not match 0644");
  }
  let stagedRecord;
  try {
    stagedRecord = H.parseInstallRecord(stagedRecordPath);
  } catch (error) {
    failInput(`the staged program install record cannot be read: ${error.message}`);
  }
  if (
    stagedRecord.VERSION !== preflight.targetVersion ||
    stagedRecord.VERSION !== ledger.target.version ||
    path.resolve(stagedRecord.PREFIX) !== ctx.prefix ||
    path.resolve(stagedRecord.HOME) !== ctx.home
  ) {
    failInput("the staged program install record version or roots do not match the operation");
  }

  // Staged transformed config (when the declaration transforms it).
  const configStage = (ledger.artifacts && ledger.artifacts.config_stage) || staging.configStage;
  if (wantsTransform) {
    if (!ledger.artifacts.config_origin_sha256) {
      failInput("the ledger has no recorded original config digest");
    }
    if (
      !ctx.configPath ||
      !fs.existsSync(ctx.configPath) ||
      fs.lstatSync(ctx.configPath).isSymbolicLink() ||
      !fs.statSync(ctx.configPath).isFile()
    ) {
      failInput("the live config is missing or unsafe before the switch");
    }
    if (H.fileSha256(ctx.configPath) !== ledger.artifacts.config_origin_sha256) {
      failInput("the live config changed after the staged config was prepared");
    }
    if (!ledger.artifacts.config_mode || modeStringOf(ctx.configPath) !== ledger.artifacts.config_mode) {
      failInput("the live config mode changed after the staged config was prepared");
    }
    if (
      !configStage ||
      !fs.existsSync(configStage) ||
      fs.lstatSync(configStage).isSymbolicLink() ||
      !fs.statSync(configStage).isFile()
    ) {
      failInput("the staged config file is missing or unsafe");
    }
    if (!ledger.artifacts.config_mode || modeStringOf(configStage) !== ledger.artifacts.config_mode) {
      failInput("the staged config mode does not match the recorded staged config mode");
    }
    if (!ledger.artifacts.config_stage_sha256) {
      failInput("the ledger has no recorded staged config digest");
    }
    if (H.fileSha256(configStage) !== ledger.artifacts.config_stage_sha256) {
      failInput("the staged config digest does not match the recorded staged config digest");
    }
    try {
      H.configParse(configStage);
    } catch (error) {
      failInput(`the staged config cannot be parsed: ${error.message}`);
    }
  }

  const dbStage = staging.dbStage;
  {
    if (!dbStage || !fs.existsSync(dbStage) || fs.lstatSync(dbStage).isSymbolicLink() || !fs.statSync(dbStage).isFile()) {
      failInput("the staged database copy is missing or unsafe");
    }
    const stageCompanions = DB_SIDECARS.filter((suffix) => fs.lstatSync(`${dbStage}${suffix}`, { throwIfNoEntry: false }));
    if (stageCompanions.length > 0) {
      failInput(`staged database companion file(s) ${stageCompanions.join(", ")} are present`);
    }
    if (modeStringOf(dbStage) !== "0600") failInput("staged database permissions changed");
  }
  if (preparedMode || !migration) {
    if (!ledger.pre_cutover_db_digest || H.dbContentDigest(dbStage).sha256 !== ledger.pre_cutover_db_digest) {
      failInput("the staged database content digest does not match the recorded source baseline");
    }
    if (!Number.isInteger(ledger.source.db_user_version) || H.dbInfo(dbStage).user_version !== ledger.source.db_user_version) {
      failInput("the staged database schema does not match the recorded source baseline");
    }
    const stagedVerify = H.verifyDb(dbStage);
    if (!(stagedVerify.integrity.length === 1 && stagedVerify.integrity[0] === "ok") || stagedVerify.foreign_key_violations !== 0) {
      failInput("the staged database failed integrity verification");
    }
    for (const table of H.V1_TABLES) {
      if (!stagedVerify.tables.includes(table)) {
        failInput(`the staged database is missing table ${table}`);
      }
    }
    const expectedNodeId = ledger.source && ledger.source.node_id;
    const stagedNodeId = Array.isArray(stagedVerify.local_identity) ? stagedVerify.local_identity[0] : null;
    if (expectedNodeId && stagedNodeId !== expectedNodeId) {
      failInput("the staged database identity does not match the operation source identity");
    }
  } else {
    if (!ledger.post_migration_db_sha256 || H.fileSha256(dbStage) !== ledger.post_migration_db_sha256) {
      failInput("the staged database file digest does not match the recorded migrated target digest");
    }
    let digest;
    try {
      digest = validateMigratedStaging(ledger, preflight, staging);
    } catch (error) {
      failInput(`the staged migrated database failed validation: ${error.message}`);
    }
    if (!digest || digest !== ledger.post_migration_db_digest) {
      failInput("the staged database content digest does not match the recorded migrated target digest");
    }
  }
}

function switchOver(ctx, ledger, preflight, staging, bpkg) {
  const refuse = (reason) => {
    const detail = `refusing the switch: ${reason}; the original installation and staged evidence are preserved for manual recovery`;
    markNeedsManual(ctx, ledger, "switched", detail);
    fail(EXIT_MANUAL, detail);
  };
  const opid = ledger.opid;
  const oldProgram = preflight.oldProgram;
  const migration = Boolean(preflight.upgradeDeclaration && preflight.upgradeDeclaration.migration);
  const hasConfigTransform = Boolean(ledger.artifacts.config_stage);
  const preDb = path.join(ctx.dataDir, `.nexcab-upgrade-${opid}.pre.sqlite`);
  const preConfig = path.join(ctx.home, `.nexcab-upgrade-${opid}.pre.toml`);
  const configStage = ledger.artifacts.config_stage;

  // Only a first forward switch is supported. Any interruption at or after
  // the switch intent is handled by --recover as manual; there is no
  // positive switch continuation/reconciliation branch here.
  if (ledger.commit_point_at || Number(ledger.switch_progress || 0) > 0) {
    refuse("a switch was already started or committed; partial or repeated switches are not resumed");
  }
  for (const [label, target] of [
    ["old program", oldProgram],
    ["pre-cutover database", preDb],
    ["pre-cutover config", preConfig],
  ]) {
    if (fs.existsSync(target) || fs.lstatSync(target, { throwIfNoEntry: false }) !== undefined) {
      refuse(`a pre-existing ${label} path exists (${target}); the cutover scene is not resumed`);
    }
  }
  if (
    !fs.existsSync(ctx.programDir) ||
    fs.lstatSync(ctx.programDir).isSymbolicLink() ||
    !fs.statSync(ctx.programDir).isDirectory()
  ) {
    refuse("the installed program directory is missing or unsafe before the switch");
  }
  const backup = verifyBackupTree(ctx, ledger);
  for (const entry of backup.files) {
    if (entry.path === "home/data/nexcab.sqlite") continue;
    const live = entry.path.startsWith("program/") ? path.join(ctx.programDir, entry.path.slice(8)) : path.join(ctx.home, entry.path.slice(5));
    if (!fs.lstatSync(live, { throwIfNoEntry: false })?.isFile() || modeStringOf(live) !== entry.mode || H.fileSha256(live) !== entry.sha256) {
      refuse(`source file changed since backup: ${entry.path}`);
    }
  }
  verifyStagedInputs(ctx, ledger, preflight, staging, bpkg);
  ledger.artifacts.old_program = oldProgram;
  ledger.artifacts.pre_db = migration ? preDb : null;
  ledger.artifacts.pre_config = hasConfigTransform ? preConfig : null;
  if (H.WINDOWS) {
    for (const location of [ctx.programDir, ctx.home, ctx.dataDir, staging.programStage]) checkWindowsAncestors(location);
  }
  // Keep the guard across every rename, until the paired target is durable.
  try {
    writeUpgradeGuard(ctx);
  } catch (error) {
    refuse(`cannot record the persistent upgrade guard: ${error.message}`);
  }
  ledger.switch_progress = 0;
  saveLedger(ctx, ledger);

  // Checkpoints are persisted after each rename for crash evidence only; a
  // crash at any checkpoint turns into manual recovery, never auto-resume.
  const markProgress = (value) => {
    ledger.switch_progress = value;
    saveLedger(ctx, ledger);
  };
  try {
    H.publishRename(ctx.programDir, oldProgram);
  } catch (error) {
    refuse(`cannot move the installed program aside: ${error.message}`);
  }
  markProgress(1);
  try {
    H.publishRename(staging.programStage, ctx.programDir);
  } catch (error) {
    refuse(`cannot move the staged program into place: ${error.message}`);
  }
  markProgress(2);
  if (migration) {
    try {
      H.publishRename(ctx.dbPath, preDb);
    } catch (error) {
      refuse(`cannot move the live database aside: ${error.message}`);
    }
    markProgress(3);
    try {
      H.publishRename(staging.dbStage, ctx.dbPath);
    } catch (error) {
      refuse(`cannot move the staged migrated database into place: ${error.message}`);
    }
    markProgress(4);
  }
  if (hasConfigTransform) {
    try {
      H.publishRename(ctx.configPath, preConfig);
    } catch (error) {
      refuse(`cannot move the live config aside: ${error.message}`);
    }
    markProgress(5);
    try {
      H.publishRename(configStage, ctx.configPath);
    } catch (error) {
      refuse(`cannot move the staged config into place: ${error.message}`);
    }
    markProgress(6);
  }
  const configDigest = ledger.artifacts.config_stage_sha256 || backup.files.find((entry) => entry.path === "home/config.toml").sha256;
  if (!sameDigestMaps(fileDigestMap(ctx.programDir), ledger.target.program_files) ||
      H.fileSha256(ctx.configPath) !== configDigest || migrationDbCompanionProblem(ctx) ||
      H.fileSha256(ctx.dbPath) !== (migration ? ledger.post_migration_db_sha256 : ledger.pre_cutover_db_sha256)) {
    refuse("published target differs from the verified inputs");
  }
  ledger.commit_point_at = now();
  ledger.committed = { config_sha256: configDigest, identity_files: fileDigestMap(path.join(ctx.home, "identity")) };
  stepResult(ctx, ledger, "switched", "ok", `commit point ${ledger.commit_point_at}`);
  removeUpgradeGuard(ctx);
}

function verifyUpgrade(ctx, ledger, preflight) {
  const migration = preflight.upgradeDeclaration && preflight.upgradeDeclaration.migration;
  const expectedSchema = migration ? Number(preflight.upgradeDeclaration.schema.to) : 1;
  const managed = ledger.service_policy && isManaged(preflight.service) && preflight.service.active === "active";
  let child;
  let runtimeDir;
  let stop;
  let managedProcess;
  try {
    if (managed && H.WINDOWS) {
      const service = windowsService(ctx);
      if (service.ownership !== "owned" || service.active !== "inactive") {
        throw new Error("the owned Windows service must still be stopped before verification");
      }
      require("./upgrade_windows.js").windowsPlatform().control("start", (current) => {
        const owned = windowsService(ctx, current);
        return owned.ownership === "owned" && owned.active === "inactive";
      });
      runtimeDir = process.env.USERNAME;
    } else if (managed) {
      const ownership = unitControllable(ctx);
      if (!ownership.owned) throw new Error(ownership.detail);
      const start = spawnSync("systemctl", ["--user", "start", "nexcab.service"], { encoding: "utf8", timeout: 60000 });
      if (start.status !== 0) throw new Error("the service could not be started after the switch");
      runtimeDir = resolveUserRuntimeDir();
    } else {
      runtimeDir = H.WINDOWS ? `nexcab-upgrade-${ledger.opid}` : fs.mkdtempSync(path.join(os.tmpdir(), "nx-v-"));
      ledger.artifacts.verify_runtime = runtimeDir;
      if (H.WINDOWS) child = launchTransient(ctx.programDir, ctx.home, runtimeDir);
      else {
        child = spawn(path.join(ctx.programDir, "bin", "nexcabd"), ["--home", ctx.home], {
          env: { ...process.env, XDG_RUNTIME_DIR: runtimeDir }, stdio: "ignore",
        });
        child.on("error", () => {});
      }
      ledger.artifacts.verify_pid = child.pid || null;
      saveLedger(ctx, ledger);
    }
    const windows = H.WINDOWS ? require("./upgrade_windows.js").windowsPlatform() : null;
    if (windows && managed) {
      const deadline = Date.now() + H.READY_TIMEOUT_MS;
      do {
        const current = windowsService(ctx);
        if (current.ownership !== "owned") throw new Error("Windows service ownership changed after starting");
        if (current.pid > 0) {
          managedProcess = windows.pinProcess(current.pid, path.join(ctx.programDir, "bin", "nexcabd.exe"));
          break;
        }
        syncWait(100);
      } while (Date.now() < deadline);
      if (!managedProcess) throw new Error("Windows service child did not become attributable");
    }
    const observedProcess = managedProcess || child;
    const status = waitForReady(ctx.programDir, runtimeDir, H.READY_TIMEOUT_MS,
      observedProcess && (() => processExited(observedProcess)), windows ? observedProcess : null);
    if (!status) {
      const early = child && processExited(child) ? "the daemon exited before becoming ready; " : "";
      throw new Error(`${early}the ${managed ? "service" : "daemon"} did not become ready after the switch`);
    }
    verifyRunningChecks(ctx, runtimeDir, status, preflight, expectedSchema, {
      expectedPid: managed ? (H.WINDOWS ? managedProcess.pid : H.systemctlMainPid("nexcab.service")) : child.pid,
      process: H.WINDOWS ? (managedProcess || child) : null,
    });
    if (!managed) {
      stop = stopTransientDaemon(child, ctx);
      if (!stop.confirmed || (H.WINDOWS && stop.code !== 0)) throw new Error(stop.detail || "verification daemon did not exit successfully");
      delete ledger.artifacts.verify_pid;
      const problem = migrationDbCompanionProblem(ctx);
      if (problem) throw new Error(problem);
    }
    ledger.post_verified_db_sha256 = H.fileSha256(ctx.dbPath);
    stepResult(ctx, ledger, "verified", "ok", managed ? "managed service verified" : "transient daemon verified and stopped");
  } catch (error) {
    stop ??= managed ? stopUserService(ctx) : stopTransientDaemon(child, ctx);
    failVerification(ctx, ledger, error.message, stop.confirmed, stop.detail);
  } finally {
    managedProcess?.dispose();
  }
}

function failVerification(ctx, ledger, reason, stopConfirmed, stopDetail) {
  const companions = DB_SIDECARS.filter((suffix) => fs.lstatSync(`${ctx.dbPath}${suffix}`, { throwIfNoEntry: false }));
  const stopNote =
    stopConfirmed === true
      ? "the service is confirmed stopped; the new database and the backup are preserved for manual recovery"
      : `stop unconfirmed${stopDetail ? ` (${stopDetail})` : ""}: the service may still be running and its stop is not confirmed; the new database and the backup are preserved for manual recovery`;
  const detail = [
    reason,
    ...(companions.length > 0 ? [`database companion file(s) ${companions.join(", ")} are present and preserved`] : []),
    stopNote,
    "automatic rollback and old-service start are not performed; the pre-upgrade backup is restored only by an explicit isolated new-root restore: --restore-backup <backup> --restore-prefix <prefix> --restore-home <home>; see the ledger failure.manual_path or --status for the manual recovery path",
  ].join("; ");
  markNeedsManual(ctx, ledger, "verified", detail);
  fail(EXIT_MANUAL, detail);
}

module.exports = {
  verifyStagedInputs,
  switchOver,
  verifyUpgrade,
};
