"use strict";

// Orchestration, preflight and the CLI operation entry points. Domain logic
// lives in the sibling upgrade_*.js modules: common helpers and ledger state,
// cross-language locks, evidence and digest judgements, consistent backup,
// staging/migration, cutover and controlled verification, service and gateway
// inspection, finite pre-switch recovery, and isolated new-root restore.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const H = require("./upgrade.js");
const {
  EXIT_OK,
  EXIT_INTERNAL,
  EXIT_REJECTED,
  EXIT_BLOCKED,
  EXIT_MANUAL,
  now,
  syncWait,
  fail,
  directorySizeBytes,
  fileDigestMap,
  sameDigestMaps,
  archiveLedgerHistory,
  canonicalForCheck,
  privateMode,
  checkWindowsAncestors,
  ensurePrivateDirectory,
  verifyBackupDestination,
  evaluateSpaceBudget,
  resolveContext,
  leaseHint,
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
} = require("./upgrade_common.js");
const {
  acquireUpgradeLock,
  releaseUpgradeLock,
  acquireInstanceLock,
  releaseInstanceLock,
  waitForInstanceLockReleased,
} = require("./upgrade_lock.js");
const {
  unitState,
  isManaged,
  unitControllable,
  parseGatewayAddress,
  portFree,
  gatewayPortFree,
  listenerPids,
  stopUserService,
} = require("./upgrade_service.js");
const {
  migrationDbCompanionProblem,
} = require("./upgrade_evidence.js");
const {
  takeBackup,
  verifyBackupTree,
} = require("./upgrade_backup.js");
const {
  PROGRAM_FILES,
  prepareStaging,
  migrateStaging,
} = require("./upgrade_stage.js");
const {
  verifyStagedInputs,
  switchOver,
  verifyUpgrade,
} = require("./upgrade_switch.js");
const {
  restoreToNewRoot,
  runRestoreBackup,
} = require("./upgrade_restore.js");

function defaultBackupRoot(prefix) {
  return H.WINDOWS ? `${prefix}.nexcab-backups` : path.join(prefix, "backups");
}

function preflightChecks(ctx, bpkg, opid, resume = null) {
  const checks = [];
  const check = (name, ok, detail) => {
    checks.push({ name, status: ok ? "ok" : "rejected", detail: detail || "" });
    if (!ok) fail(EXIT_REJECTED, `preflight rejected: ${name}: ${detail || ""}`);
  };
  const warn = (name, detail) => {
    checks.push({ name, status: "warning", detail: detail || "" });
  };
  const manifest = bpkg.manifest;
  check("platform", manifest.platform === (H.WINDOWS ? "windows" : "linux"), `package platform is ${manifest.platform}`);
  const arch = H.WINDOWS ? (process.arch === "x64" ? "x86_64" : process.arch) : spawnSync("uname", ["-m"], { encoding: "utf8" }).stdout.trim();
  check("version", /^\d+\.\d+\.\d+$/.test(manifest.version), "invalid package version");
  check("arch", manifest.arch === arch, `package arch ${manifest.arch} != ${arch}`);
  // python3 >= 3.11 provides the stdlib sqlite3 backup API and tomllib used
  // by the backup and config helpers; an older or missing interpreter would
  // otherwise fail mid-operation, so probe it here before any writes.
  const pyProbe = spawnSync(
    H.PYTHON,
    ["-c", "import sys, sqlite3, tomllib; sys.exit(0 if sys.version_info >= (3, 11) else 1)"],
    { encoding: "utf8", timeout: 30000 },
  );
  const pyFound = !pyProbe.error;
  const pyOk = pyFound && pyProbe.status === 0;
  check(
    "python3",
    pyOk,
    pyFound
      ? "python3 >= 3.11 with the stdlib sqlite3/tomllib modules is a runtime prerequisite"
      : "python3 (>= 3.11, stdlib sqlite3/tomllib) was not found on PATH",
  );

  // Install record and ownership.
  const record = ctx.record;
  check("install-record", Boolean(record && record.VERSION), "install record is readable");
  check("install-roots", record.PREFIX === ctx.prefix && record.HOME === ctx.home, "install record roots do not match");
  if (H.WINDOWS) {
    const manifestPath = path.join(ctx.programDir, "manifest.json");
    const helperPath = path.join(ctx.programDir, "service", "common.ps1");
    const source = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const helper = source.files?.find((file) => file.path === "common.ps1");
    check("source-lock-protocol", source.platform === "windows" && source.version === record.VERSION &&
      source.files?.some((file) => file.path === "upgrade.ps1") &&
      source.files?.some((file) => file.path === "upgrade/upgrade_windows.js") &&
      helper?.sha256 === H.fileSha256(helperPath) &&
      fs.readFileSync(helperPath, "utf8").includes("function Open-NexcabPrefixLease"),
    "the source must be a Windows package with the shared installed lock protocol");
  }
  check("guard", !fs.lstatSync(path.join(ctx.dataDir, H.UPGRADE_GUARD), { throwIfNoEntry: false }), "unfinished upgrade guard");
  for (const file of [ctx.dbPath, ctx.configPath, ctx.identityKeyPath]) {
    check("source-file", fs.lstatSync(file, { throwIfNoEntry: false })?.isFile() && canonicalForCheck(file) === file, `unsafe or missing file: ${file}`);
  }
  const unit = unitState(ctx);
  // A symlinked, foreign or unmarked unit is never controlled by this tool;
  // it is preserved untouched and only blocks the upgrade when a running
  // instance would have to be stopped through it (checked below).
  if (unit.ownership === "symlink") {
    warn("service-unit", `${ctx.unitPath} is a symlink; it is preserved untouched and never controlled`);
  }
  if (unit.ownership === "foreign") {
    warn("service-unit", `${ctx.unitPath} is not managed by this installation; it is preserved untouched and never controlled`);
  }

  // Installed database identity and schema.
  const dbInfo = H.dbInfo(ctx.dbPath);
  check("database-schema", dbInfo.user_version === 1, "unsupported source schema");
  check("database-permissions", privateMode(ctx.dbPath) === "0600", "database must be 0600");
  check("database-exists", dbInfo.exists, `${ctx.dbPath} is missing`);
  check("database-magic", dbInfo.magic_ok === true, "the database is truncated or not SQLite");
  check(
    "database-marker",
    dbInfo.application_id === H.APPLICATION_ID,
    `application_id is ${dbInfo.application_id}, expected ${H.APPLICATION_ID} (prototype or unknown source databases are not supported)`,
  );
  check(
    "database-journal",
    dbInfo.write_version === 1 && dbInfo.read_version === 1,
    "the database is not in rollback-journal mode (WAL is not supported)",
  );
  for (const suffix of ["-journal", "-wal", "-shm"]) {
    check(
      `database-sidecar${suffix}`,
      dbInfo[`sidecar${suffix.replace("-", "_")}`] !== true,
      `a database companion file ${suffix} is present; a writer is active or the shutdown was unclean`,
    );
  }
  const dbVerify = H.verifyDb(ctx.dbPath);
  check("database-index", dbVerify.indexes.includes("tcp_mappings_port_unique"), "missing TCP port index");
  check("database-integrity", dbVerify.integrity.length === 1 && dbVerify.integrity[0] === "ok", `integrity_check: ${dbVerify.integrity.join(",")}`);
  check("database-foreign-keys", dbVerify.foreign_key_violations === 0, "foreign_key_check reported violations");
  for (const table of H.V1_TABLES) {
    check(`table-${table}`, dbVerify.tables.includes(table), `table ${table} is missing`);
  }
  check(
    "local-identity",
    Array.isArray(dbVerify.local_identity) && dbVerify.local_identity.length === 1 && /^[0-9a-f]{64}$/.test(dbVerify.local_identity[0]),
    "local_identity must hold exactly one 64-hex node id",
  );
  const nodeId = dbVerify.local_identity[0];

  // Home completeness.
  check("config-exists", fs.existsSync(ctx.configPath), `${ctx.configPath} is missing`);
  check("identity-exists", fs.existsSync(ctx.identityKeyPath), `${ctx.identityKeyPath} is missing`);
  const config = H.configParse(ctx.configPath);
  check("config-parse", config.parsed === true, "config.toml does not parse");
  const daemon = config.daemon || {};
  const gateway = parseGatewayAddress(config);
  check("gateway-config", gateway.ok, gateway.detail);
  const nodePort = Number.isInteger(daemon.port) ? daemon.port : 5022;

  // Running instance and service state. Fail-closed: without flock the home
  // instance lock cannot be probed or held, so neither a running writer nor
  // critical-section exclusion can be proven.
  const service = {
    unit: ctx.unitPath,
    ownership: unit.ownership,
    managed_by_systemd: unit.ownership === "owned" && H.systemctlAvailable(),
    enabled: "unknown",
    active: "unknown",
  };
  if (H.WINDOWS) {
    check("service-state", unit.ownership === "absent" || (unit.ownership === "owned" && ["active", "inactive"].includes(unit.active)),
      "Windows service is foreign or its state cannot be established");
    service.active = unit.active || "inactive";
    service.enabled = unit.enabled || "unknown";
  }
  if (service.managed_by_systemd) {
    const state = H.systemctlState("nexcab.service");
    service.enabled = state.enabled;
    service.active = state.active;
    check("service-state", ["active", "inactive", "failed"].includes(state.active), "service state is uncertain");
  }
  const lockProbe = H.probeInstanceLock(ctx.lockPath);
  // An active managed service holds the home instance lock itself; confirm the
  // kernel lock holder is that service's MainPID (or a descendant) so a real
  // active service is not misrejected while an unrelated writer still is.
  let lockHeldByActiveService = false;
  if (lockProbe === "held" && isManaged(service) && service.active === "active" && !H.WINDOWS) {
    const mainPid = H.systemctlMainPid("nexcab.service");
    if (mainPid > 0) {
      const holders = H.lockHolderInfo(ctx.lockPath, mainPid);
      lockHeldByActiveService = holders.supported === true && holders.related === true;
    }
  }
  if (H.WINDOWS && lockProbe === "held" && isManaged(service) && service.active === "active") {
    lockHeldByActiveService = unit.pid > 0 &&
      require("./upgrade_windows.js").windowsPlatform().pipePid(process.env.USERNAME) === unit.pid;
  }
  check(
    "instance-lock",
    lockProbe !== "held" || lockHeldByActiveService,
    "a running instance holds the home instance lock; stop it (service or foreground) before upgrading",
  );
  check(
    "instance-lock-available",
    lockProbe !== "unavailable",
    "flock is unavailable; the home instance lock cannot be verified or held; refusing to proceed",
  );
  // Version path.
  const sourceVersion = record.VERSION;
  const targetVersion = manifest.version;
  const upgradeDeclaration = manifest.upgrade || null;
  let pathKind = null;
  if (H.compareVersions(sourceVersion, targetVersion) === 0) {
    // Same-version same-format replacement. The installed program files must
    // be byte-identical to the target package's program files, so a reused
    // version number cannot mask a swapped binary. The installed program
    // directory stores the package's root scripts under service/; hash the
    // actual files on both sides (the installed manifest.json is the package
    // manifest and does not record the service/ layout).
    const installedManifestPath = path.join(ctx.programDir, "manifest.json");
    check(
      "installed-identifiable",
      fs.existsSync(installedManifestPath),
      `${installedManifestPath} is missing; the installed program cannot be identified`,
    );
    for (const [installedRelative, packageRelative] of PROGRAM_FILES) {
      if (packageRelative === "manifest.json") continue;
      const installedPath = path.join(ctx.programDir, installedRelative);
      const packagePath = path.join(bpkg.dir, packageRelative);
      const installedOk =
        fs.existsSync(installedPath) && !fs.lstatSync(installedPath).isSymbolicLink();
      const packageOk =
        fs.existsSync(packagePath) && !fs.lstatSync(packagePath).isSymbolicLink();
      check(
        `same-version-content-${installedRelative}`,
        installedOk && packageOk && H.fileSha256(installedPath) === H.fileSha256(packagePath),
        `same version but different content for ${installedRelative}`,
      );
    }
    check("same-version-schema", !upgradeDeclaration?.schema || (upgradeDeclaration.schema.from === dbInfo.user_version && upgradeDeclaration.schema.to === dbInfo.user_version), "same-version replacement cannot change schema");
    check("same-version-no-migration", !upgradeDeclaration?.migration, "replacement cannot run a migration");
    pathKind = "replacement";
  } else if (H.compareVersions(sourceVersion, targetVersion) === -1) {
    // Successor path declared by the target package (source < target).
    check("successor-declared", Boolean(upgradeDeclaration), `no upgrade declaration for the successor version ${targetVersion}`);
    const fromVersions = upgradeDeclaration.from_versions;
    check(
      "successor-from-version",
      Array.isArray(fromVersions) && fromVersions.includes(sourceVersion),
      `${sourceVersion} is not a declared source version of ${targetVersion}`,
    );
    const schema = upgradeDeclaration.schema || {};
    check(
      "successor-schema-from",
      schema.from === dbInfo.user_version,
      `installed database schema ${dbInfo.user_version} != declared schema.from ${schema.from}`,
    );
    check(
      "successor-schema-order",
      Number.isInteger(schema.to) && schema.to >= schema.from,
      `declared schema.to ${schema.to} is invalid`,
    );
    const migration = upgradeDeclaration.migration;
    check("successor-migration", Boolean(migration && migration.driver && Array.isArray(migration.plan)), "the declaration lacks a migration driver/plan");
    if (migration) {
      const driverPath = path.join(bpkg.dir, migration.driver);
      check(
        "successor-driver",
        (!H.WINDOWS || /\.(py|exe)$/i.test(migration.driver)) &&
        manifest.files.some((file) => file.path === migration.driver && file.mode === "0755") && fs.existsSync(driverPath) && !fs.lstatSync(driverPath).isSymbolicLink() && fs.statSync(driverPath).isFile(),
        `migration driver ${migration.driver} is missing from the package`,
      );
      let expected = Number(schema.from) + 1;
      for (const step of migration.plan) {
        check(
          `migration-plan-${step.version}`,
          step.version === expected && typeof step.name === "string" && typeof step.sql === "string",
          `migration plan step ${step.version} breaks the contiguous sequence (expected ${expected})`,
        );
        expected += 1;
      }
      check("migration-plan-range", expected - 1 === Number(schema.to), "the migration plan does not reach schema.to");
    }
    pathKind = "successor";
  } else {
    // source > target: a downgrade is never allowed.
    check("version-path", false, `downgrade from ${sourceVersion} to ${targetVersion} is rejected`);
  }

  // Port occupancy. When the home instance lock is held by the active
  // managed service itself, that service may be listening on these ports
  // right now: the occupancy check is deferred until after the service has
  // been stopped and its stop/lock release confirmed (runUpgrade re-checks
  // before any write, so a foreign occupant after the stop rejects).
  if (lockHeldByActiveService) {
    checks.push({
      name: "node-port-free",
      status: "deferred",
      detail: "deferred until the active managed service is stopped and the instance lock is released",
    });
    if (gateway.ok) {
      checks.push({
        name: "gateway-port-free",
        status: "deferred",
        detail: "deferred until the active managed service is stopped and the instance lock is released",
      });
    }
  } else {
    // The gateway is probed on its configured numeric bind host (default
    // 127.0.0.1:5080 is never skipped; IPv4 and IPv6 are both supported).
    check("node-port-free", portFree("127.0.0.1", nodePort), `the node listener port ${nodePort} is occupied by another process`);
    if (gateway.ok) {
      check(
        "gateway-port-free",
        gatewayPortFree(gateway),
        `the gateway port ${gateway.port} on ${gateway.host} is occupied by another process`,
      );
    }
  }

  // Space budget: program staging + database staging + backup + headroom.
  const programStageBytes = directorySizeBytes(bpkg.dir);
  const dbBytes = dbInfo.size;
  const services = path.join(ctx.home, "services");
  const configBytes = fs.statSync(ctx.configPath).size;
  const backupBytes = directorySizeBytes(ctx.programDir) + dbBytes + configBytes +
    directorySizeBytes(path.join(ctx.home, "identity")) + (fs.existsSync(services) ? directorySizeBytes(services) : 0);
  const headroom = Math.max(64 * 1024 * 1024, Math.floor(0.1 * (programStageBytes + dbBytes + backupBytes)));
  const rawBackupDir = resume?.backup_dir || (ctx.options.backupDir
    ? (H.WINDOWS ? canonicalForCheck(ctx.options.backupDir) : path.resolve(ctx.options.backupDir))
    : path.join(defaultBackupRoot(ctx.prefix), `nexcab-${opid}`));
  const backupCheck = verifyBackupDestination(ctx, rawBackupDir);
  const backupDir = backupCheck.path;
  if (H.WINDOWS) checkWindowsAncestors(backupDir);
  check("backup-path", backupCheck.ok, backupCheck.detail);
  const backedUp = resume && stepDone(resume, "backed-up");
  check("backup-not-present", backedUp || !fs.lstatSync(backupDir, { throwIfNoEntry: false }),
    `the backup directory already exists; refusing to overwrite: ${backupDir}`);
  const volume = (name, dir, bytes) => {
    while (!fs.existsSync(dir)) dir = path.dirname(dir);
    return { name, dev: fs.statSync(dir).dev, free: H.freeBytes(dir), bytes };
  };
  const volumes = [volume("prefix", path.dirname(ctx.programDir), programStageBytes),
    volume("home", ctx.dataDir, dbBytes), volume("config", ctx.home, configBytes)];
  if (!backedUp) volumes.push(volume("backup", path.dirname(backupDir), backupBytes));
  for (const item of evaluateSpaceBudget(volumes, headroom)) check(item.name, item.ok, item.detail);

  // Cutover target names must not pre-exist.
  const oldProgram = `${ctx.programDir}.old-${opid}`;
  check("old-program-absent", !fs.existsSync(oldProgram), `${oldProgram} already exists; resolve it manually`);

  return {
    checks,
    pathKind,
    nodeId,
    dbInfo,
    config,
    service,
    sourceVersion,
    targetVersion,
    upgradeDeclaration,
    backupDir,
    gateway,
    oldProgram,
  };
}

// --- completion ---------------------------------------------------------------------

function completeUpgrade(ctx, ledger) {
  stepIntent(ctx, ledger, "completed");
  ledger.completed_at = now();
  ledger.phase = "completed";
  stepResult(ctx, ledger, "completed", "ok", `opid ${ledger.opid}`);
}

// --- upgrade operation ----------------------------------------------------------------

// A new upgrade operation must never overwrite an unfinished or needs-manual
// ledger. Called with the upgrade lock held; the old ledger bytes are left
// untouched on rejection. Terminal ledgers are rotated into the history
// directory without losing their bytes.
function guardExistingLedgerForNewOperation(ctx) {
  const existing = loadLedger(ctx);
  if (existing === undefined) {
    fail(
      EXIT_BLOCKED,
      `the existing upgrade ledger ${ctx.stateFile} cannot be parsed; refusing a new operation and leaving its bytes untouched`,
    );
  }
  if (!existing) return null;
  if (existing.phase !== "completed") {
    if (existing.phase !== "in-progress") {
      fail(
        EXIT_MANUAL,
        `an earlier operation ${existing.opid} is ${existing.phase}; resolve it manually with --status/--recover before starting a new operation; the existing ledger is left untouched`,
      );
    }
    fail(
      EXIT_BLOCKED,
      `an unfinished operation ${existing.opid} (phase ${existing.phase}) is recorded; run --status/--recover before starting a new operation; the existing ledger is left untouched`,
    );
  }
  return existing;
}

// Copy a caller-supplied archive into a fresh controlled file and use only
// that copy for digest verification, extraction and consumption. The original
// archive path is not reopened after the copy.
function copyControlledArchive(source, destination) {
  const stat = fs.lstatSync(source, { throwIfNoEntry: false });
  if (!stat || stat.isSymbolicLink() || !stat.isFile()) {
    fail(EXIT_REJECTED, `archive not found or unsafe: ${source}`);
  }
  try {
    fs.copyFileSync(source, destination);
    fs.chmodSync(destination, 0o600);
  } catch (error) {
    fail(EXIT_INTERNAL, `cannot copy the archive into a controlled temporary copy: ${error.message}`);
  }
}

function recheckWindowsSource(ctx, preflight) {
  if (!H.WINDOWS) return;
  const current = resolveContext(ctx.options);
  if (current.programDir !== ctx.programDir || current.home !== ctx.home ||
      JSON.stringify(current.record) !== JSON.stringify(ctx.record)) {
    fail(EXIT_REJECTED, "the Windows installation record changed while taking the instance lease");
  }
  for (const file of [ctx.dbPath, ctx.configPath, ctx.identityKeyPath]) {
    if (canonicalForCheck(file) !== file || privateMode(file) !== "0600") {
      fail(EXIT_REJECTED, `unsafe Windows source after taking the instance lease: ${file}`);
    }
  }
  const info = H.dbInfo(ctx.dbPath);
  if (info.user_version !== preflight.dbInfo.user_version || info.application_id !== H.APPLICATION_ID ||
      info.read_version !== 1 || info.write_version !== 1 || info.sidecar_wal || info.sidecar_shm || info.sidecar_journal ||
      H.verifyDb(ctx.dbPath).local_identity?.[0] !== preflight.nodeId) {
    fail(EXIT_REJECTED, "Windows source identity, schema or journal changed while taking the instance lease");
  }
}

function createWorkDirectory(label) {
  if (H.WINDOWS) {
    const result = path.join(os.tmpdir(), label + H.makeOpId());
    ensurePrivateDirectory(result);
    return result;
  }
  const result = fs.mkdtempSync(path.join(os.tmpdir(), label));
  fs.chmodSync(result, 0o700);
  return result;
}

function runUpgrade(options) {
  let ctx = H.WINDOWS && !options.dryRun ? null : resolveContext(options);
  if (!options.archive || !options.expectedSha256) {
    fail(EXIT_INTERNAL, "--archive and --expected-sha256 are required for an upgrade");
  }
  if (!/^[0-9a-fA-F]{64}$/.test(options.expectedSha256)) {
    fail(EXIT_INTERNAL, "--expected-sha256 must be 64 hexadecimal characters");
  }
  const archivePath = H.WINDOWS ? canonicalForCheck(options.archive) : path.resolve(options.archive);
  const expected = options.expectedSha256.toLowerCase();
  const workDir = createWorkDirectory("nexcab-upgrade-");
  let bpkg = null;
  let instanceHolder = null;
  let upgradeLease = null;
  let ledgerCreated = false;
  let actual = null;
  const report = { tool: H.TOOL, mode: "upgrade", checks: [], steps: {} };
  try {
    const archiveCopy = path.join(workDir, H.WINDOWS ? "archive.zip" : "archive.tar.gz");
    copyControlledArchive(archivePath, archiveCopy);
    actual = H.fileSha256(archiveCopy);
    if (actual !== expected) {
      fail(EXIT_REJECTED, `external archive SHA-256 mismatch: expected ${expected}, got ${actual}; nothing was changed`);
    }
    bpkg = H.extractVerifiedPackage(archiveCopy, workDir);
    report.package = {
      version: bpkg.manifest.version,
      platform: bpkg.manifest.platform,
      arch: bpkg.manifest.arch,
      archive_sha256: actual,
    };
    const opid = H.makeOpId();
    if (options.dryRun) {
      // Read-only rehearsal: no state directory, no lock, no writes.
      guardExistingLedgerForNewOperation(ctx);
      const preflight = preflightChecks(ctx, bpkg, opid);
      report.path_kind = preflight.pathKind;
      report.source_version = preflight.sourceVersion;
      report.target_version = preflight.targetVersion;
      report.backup_dir_default = preflight.backupDir;
      report.checks = preflight.checks;
      report.message = "dry run: all preflight checks passed; nothing was changed";
      return emit(options, report, EXIT_OK);
    }
    upgradeLease = acquireUpgradeLock(H.WINDOWS ? leaseHint(options) : ctx);
    if (H.WINDOWS) ctx = resolveContext(options);
    const existingLedger = guardExistingLedgerForNewOperation(ctx);
    const preflight = preflightChecks(ctx, bpkg, opid);
    const ledger = newLedger(ctx, {
      opid,
      source: { version: preflight.sourceVersion, db_user_version: preflight.dbInfo.user_version, node_id: preflight.nodeId },
      target: {
        version: preflight.targetVersion,
        archive_sha256: actual,
        archive_path: archivePath,
        schema_to: preflight.upgradeDeclaration?.schema?.to ?? preflight.dbInfo.user_version,
      },
      service: preflight.service,
      backupDir: preflight.backupDir,
    });
    if (existingLedger) archiveLedgerHistory(ctx, existingLedger);
    stepIntent(ctx, ledger, "preflight");
    ledgerCreated = true;
    stepResult(ctx, ledger, "preflight", "ok", `path ${preflight.pathKind}; node ${preflight.nodeId.slice(0, 12)}...`);
    report.path_kind = preflight.pathKind;
    report.source_version = preflight.sourceVersion;
    report.target_version = preflight.targetVersion;
    report.checks = preflight.checks;

    stepIntent(ctx, ledger, "stopped");
    const wasActive = isManaged(preflight.service) && preflight.service.active === "active";
    if (wasActive) {
      const stop = stopUserService(ctx);
      if (!stop.confirmed) {
        fail(EXIT_BLOCKED, `the active service could not be confirmed stopped (${stop.detail || "stop unconfirmed"}); no changes were made; stop it manually`);
      }
      const lockState = H.probeInstanceLock(ctx.lockPath);
      if (lockState !== "free") {
        fail(EXIT_BLOCKED, `the service did not release the instance lock after stop (state: ${lockState}); no changes were made; stop it manually`);
      }
      // Port occupancy was deferred in preflight while the active service
      // owned these ports; now that it is confirmed stopped and the lock is
      // free, check for foreign occupants/residual listeners before writing.
      const nodePort = Number.isInteger((preflight.config.daemon || {}).port) ? preflight.config.daemon.port : 5022;
      if (!portFree("127.0.0.1", nodePort)) {
        fail(EXIT_REJECTED, `preflight rejected after stop: the node listener port ${nodePort} is occupied by a foreign process; no installation file was changed`);
      }
      const gateway = preflight.gateway;
      if (!gatewayPortFree(gateway)) {
        fail(EXIT_REJECTED, `preflight rejected after stop: the gateway port ${gateway.port} on ${gateway.host} is occupied by a foreign process; no installation file was changed`);
      }
    }
    instanceHolder = acquireInstanceLock(ctx);
    recheckWindowsSource(ctx, preflight);
    stepResult(ctx, ledger, "stopped", "ok", wasActive ? "service stopped; it was active before" : "no running instance; nothing to stop");
    report.service = preflight.service;

    stepIntent(ctx, ledger, "backed-up");
    const backupDir = takeBackup(ctx, ledger, preflight);
    stepResult(ctx, ledger, "backed-up", "ok", backupDir);
    report.backup_dir = backupDir;

    stepIntent(ctx, ledger, "prepared");
    const staging = prepareStaging(ctx, ledger, bpkg, preflight);
    stepResult(ctx, ledger, "prepared", "ok", "program, database and config staged");

    stepIntent(ctx, ledger, "migrated");
    migrateStaging(ctx, ledger, bpkg, preflight, staging);

    stepIntent(ctx, ledger, "switched");
    switchOver(ctx, ledger, preflight, staging, bpkg);

    // The commit point is recorded. Release the instance lock now so the
    // verification daemon (or the systemd user service) can take it; the
    // post-switch state is internally consistent, so a concurrent start is
    // an ordinary post-upgrade start, not a mid-cutover race. Wait for the
    // lock to observably free before verification starts the next process.
    releaseInstanceLock(instanceHolder);
    instanceHolder = null;
    if (!waitForInstanceLockReleased(ctx.lockPath)) {
      fail(EXIT_BLOCKED, "the home instance lock did not release after the cutover; refusing to start the verification daemon");
    }

    stepIntent(ctx, ledger, "verified");
    verifyUpgrade(ctx, ledger, preflight);

    completeUpgrade(ctx, ledger);
    report.message = `upgraded ${preflight.sourceVersion} -> ${preflight.targetVersion} (${preflight.pathKind}); backup kept at ${backupDir}`;
    report.steps = ledger.steps;
    return emit(options, report, EXIT_OK);
  } catch (error) {
    report.message = error.message;
    if (error.detail) report.detail = error.detail;
    // Record the blocked state so --status/--recover can explain it. Never
    // touch an existing ledger that was rejected by the preflight guard.
    let exitClass = error.exitClass ?? EXIT_INTERNAL;
    try {
      if (ledgerCreated) {
        const ledger = loadLedger(ctx);
        if (ledger && ledger.phase === "in-progress") {
          const switchedStarted = Boolean(
            ledger.steps && ledger.steps.switched && ledger.steps.switched.intent_at,
          );
          if (switchedStarted && exitClass !== EXIT_MANUAL) exitClass = EXIT_MANUAL;
          ledger.phase = exitClass === EXIT_MANUAL ? "needs-manual" : "failed";
          ledger.failure = {
            at: now(),
            reason: error.message,
            manual_path: exitClass === EXIT_MANUAL ? manualRecoveryPath(ctx, ledger) : null,
          };
          saveLedger(ctx, ledger);
        }
      }
    } catch {
      // Ledger best effort only; the exit class stands.
    }
    report.exit_class = exitClass;
    if (options.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.error(`${H.TOOL}: ${error.message}`);
    }
    return exitClass;
  } finally {
    releaseInstanceLock(instanceHolder);
    releaseUpgradeLock(upgradeLease);
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

// --- status ---------------------------------------------------------------------------

function runStatus(options) {
  const ctx = resolveContext(options, { requireInstall: false });
  const ledger = loadLedger(ctx);
  const facts = {
    prefix: ctx.prefix,
    home: ctx.home,
    program_dir: ctx.programDir,
    installed_version: null,
    live_db_user_version: null,
    backup_dirs: [],
    instance_lock: null,
    service: null,
  };
  try {
    facts.installed_version = ctx.record?.VERSION ?? null;
    if (ctx.dbPath && fs.existsSync(ctx.dbPath)) {
      facts.live_db_user_version = H.dbInfo(ctx.dbPath).user_version;
    }
    const backupsRoot = defaultBackupRoot(ctx.prefix);
    const present = H.WINDOWS
      ? fs.lstatSync(backupsRoot, { throwIfNoEntry: false })
      : fs.existsSync(backupsRoot);
    if (present) {
      if (H.WINDOWS) {
        // The sibling directory is outside the checked program tree and may itself be the home.
        if (ctx.home && `${backupsRoot.toUpperCase()}${path.sep}`.startsWith(`${ctx.home.toUpperCase()}${path.sep}`)) {
          throw new Error("cannot list a backup root inside the installation home");
        }
        checkWindowsAncestors(backupsRoot);
      }
      facts.backup_dirs = fs
        .readdirSync(backupsRoot)
        .filter((name) => name.startsWith("nexcab-"))
        .sort();
    }
    if (ctx.lockPath) {
      facts.instance_lock = H.probeInstanceLock(ctx.lockPath);
    }
    const unit = unitState(ctx);
    facts.service = { ownership: unit.ownership };
    if (unit.ownership === "owned" && H.systemctlAvailable()) {
      const state = H.systemctlState("nexcab.service");
      facts.service.enabled = state.enabled;
      facts.service.active = state.active;
    }
  } catch (error) {
    facts.read_error = error.message;
  }
  const report = { tool: H.TOOL, mode: "status", facts };
  if (ledger === undefined) {
    report.ledger = "corrupt";
    report.message = "the upgrade ledger exists but cannot be parsed; treat the scene as unknown and follow the manual recovery path";
    return emit(options, report, EXIT_REJECTED);
  }
  if (ledger === null) {
    report.ledger = "none";
    report.message = "no upgrade operation is recorded for this prefix";
    return emit(options, report, EXIT_OK);
  }
  const steps = {};
  for (const name of H.STEP_NAMES) {
    const step = (ledger.steps || {})[name];
    if (!step) {
      steps[name] = "not-started";
    } else if (step.result_at) {
      if (step.outcome === "failed") {
        steps[name] = "failed";
      } else if (!stepDone(ledger, name)) {
        steps[name] = "result-unverified";
      } else if (name === "switched") {
        steps[name] = switchEvidenceConfirmsTarget(ctx, ledger) ? "completed" : "result-unverified";
      } else {
        steps[name] = "completed";
      }
    } else {
      // Intent recorded without a result: never infer execution or
      // completion from on-disk structure or a pre-existing program manifest.
      steps[name] = "result-unverified";
    }
  }
  report.ledger = {
    opid: ledger.opid,
    phase: ledger.phase,
    created_at: ledger.created_at,
    source: ledger.source,
    target: ledger.target,
    backup_dir: ledger.backup_dir,
    service: ledger.service,
    steps,
    failure: ledger.failure,
  };
  if (ledger.phase === "completed") {
    report.message = `operation ${ledger.opid} completed at ${ledger.completed_at || ledger.updated_at}`;
    return emit(options, report, EXIT_OK);
  }
  if (ledger.phase === "needs-manual") {
    report.message = `operation ${ledger.opid} needs manual recovery:\n${ledger.failure ? ledger.failure.manual_path || ledger.failure.reason : "unknown"}`;
    return emit(options, report, EXIT_MANUAL);
  }
  if (ledger.phase !== "in-progress") {
    report.message = `operation ${ledger.opid} is in a non-resumable state (${ledger.phase}); treat the scene as manual and inspect --status/failure evidence`;
    return emit(options, report, EXIT_MANUAL);
  }
  report.message = `operation ${ledger.opid} is ${ledger.phase}; interrupted steps are classified per-step above; re-run with --recover to resume`;
  return emit(options, report, EXIT_OK);
}

function switchEvidenceConfirmsTarget(ctx, ledger) {
  if (!ledger.commit_point_at || !ledger.committed || typeof ledger.committed !== "object") return false;
  if (!ledger.target.program_files) return false;
  try {
    if (
      !ctx.programDir ||
      !fs.existsSync(ctx.programDir) ||
      fs.lstatSync(ctx.programDir).isSymbolicLink() ||
      !fs.statSync(ctx.programDir).isDirectory()
    ) {
      return false;
    }
    const db = H.dbInfo(ctx.dbPath);
    return db.user_version === ledger.target.schema_to && db.application_id === H.APPLICATION_ID &&
      H.fileSha256(ctx.configPath) === ledger.committed.config_sha256 &&
      sameDigestMaps(fileDigestMap(path.join(ctx.home, "identity")), ledger.committed.identity_files) &&
      sameDigestMaps(fileDigestMap(ctx.programDir), ledger.target.program_files);
  } catch {
    return false;
  }
}

// --- recover --------------------------------------------------------------------------

function processMatchesRuntime(pid, ctx, runtimeDir) {
  try {
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").filter(Boolean);
    if (cmdline[0] !== path.join(ctx.programDir, "bin", "nexcabd")) return false;
    const homeIndex = cmdline.indexOf("--home");
    if (homeIndex < 0 || cmdline[homeIndex + 1] !== ctx.home) return false;
    if (!runtimeDir) return false;
    const environ = fs.readFileSync(`/proc/${pid}/environ`, "utf8").split("\0");
    return environ.includes(`XDG_RUNTIME_DIR=${runtimeDir}`);
  } catch {
    return false;
  }
}

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

// Conservative recovery stop: stop only a process/service that can be proven
// to belong to this installation or this operation's verification runtime.
// Any stop that cannot be confirmed is reported truthfully as possibly still
// running. No file or artifact is removed here.
function stopForManualRecovery(ctx, ledger) {
  if (H.WINDOWS) return serviceStopStateNote(ctx);
  const notes = [];
  const artifacts = ledger.artifacts || {};
  const pid = artifacts.verify_pid;
  if (Number.isInteger(pid) && pid > 0 && processAlive(pid)) {
    if (processMatchesRuntime(pid, ctx, artifacts.verify_runtime)) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        // The child may already be gone.
      }
      let stopped = false;
      const deadline = Date.now() + 15000;
      while (Date.now() < deadline) {
        if (!processAlive(pid) && H.probeInstanceLock(ctx.lockPath) === "free") {
          stopped = true;
          break;
        }
        syncWait(100);
      }
      if (!stopped && processMatchesRuntime(pid, ctx, artifacts.verify_runtime)) {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          // The child may already be gone.
        }
        const killDeadline = Date.now() + 5000;
        while (Date.now() < killDeadline) {
          if (!processAlive(pid) && H.probeInstanceLock(ctx.lockPath) === "free") {
            stopped = true;
            break;
          }
          syncWait(100);
        }
      }
      notes.push(
        stopped
          ? "this operation's leftover verification daemon is confirmed stopped"
          : "this operation's leftover verification daemon stop is not confirmed; it may still be running",
      );
    } else {
      notes.push("a process with the recorded verification pid is running but cannot be attributed to this operation; it was not stopped");
    }
  }
  const ownership = unitControllable(ctx);
  if (ownership.owned && H.systemctlAvailable()) {
    const state = H.systemctlState("nexcab.service");
    if (state.active === "active" || state.active === "activating") {
      const stop = stopUserService(ctx);
      notes.push(
        stop.confirmed
          ? "the owned managed service is confirmed stopped"
          : `the owned managed service stop is not confirmed (${stop.detail || "stop unconfirmed"}); it may still be running`,
      );
    }
  }
  notes.push(serviceStopStateNote(ctx));
  return notes.join("; ");
}

// Read-only verification of a ledger whose verified result was recorded but
// whose completed phase was not. No file or service is touched: the caller
// only records completed after the on-disk state matches the recorded target
// and the post-verification database baseline.
function verifyVerifiedCompletionReadOnly(ctx, ledger) {
  const problem = (message) => {
    fail(
      EXIT_MANUAL,
      `the verified ledger cannot be completed from read-only on-disk evidence: ${message}; no file or service is touched; treat the scene as manual`,
    );
  };
  if (!ctx.recordPath || !fs.existsSync(ctx.recordPath) || fs.lstatSync(ctx.recordPath).isSymbolicLink()) {
    problem("the installed program record is missing or unsafe");
  }
  let record;
  try {
    record = H.parseInstallRecord(ctx.recordPath);
  } catch (error) {
    problem(`the installed program record cannot be read: ${error.message}`);
  }
  const targetVersion = ledger.target && ledger.target.version;
  if (!targetVersion || record.VERSION !== targetVersion) {
    problem(`the installed program version ${record.VERSION} does not match the operation target ${targetVersion}`);
  }
  if (path.resolve(record.PREFIX) !== path.resolve(ctx.prefix) || path.resolve(record.HOME) !== path.resolve(ctx.home)) {
    problem("the installed program record roots do not match the operation roots");
  }
  if (fs.lstatSync(path.join(ctx.dataDir, H.UPGRADE_GUARD), { throwIfNoEntry: false })) problem("unfinished switch guard");
  if (!H.STEP_NAMES.slice(0, -1).every((name) => stepDone(ledger, name)) ||
      !switchEvidenceConfirmsTarget(ctx, ledger)) problem("the committed target does not match the operation");
  if (!ctx.configPath || !fs.existsSync(ctx.configPath) || fs.lstatSync(ctx.configPath).isSymbolicLink()) {
    problem("the installed config is missing or unsafe");
  }
  try {
    H.configParse(ctx.configPath);
  } catch (error) {
    problem(`the installed config cannot be parsed: ${error.message}`);
  }
  if (!ctx.identityKeyPath || !fs.existsSync(ctx.identityKeyPath)) {
    problem("the installed identity key is missing");
  }
  if (!ctx.dbPath || !fs.existsSync(ctx.dbPath) || fs.lstatSync(ctx.dbPath).isSymbolicLink()) {
    problem("the installed database is missing or unsafe");
  }
  const companion = migrationDbCompanionProblem(ctx);
  if (companion) problem(companion);
  let dbVerify;
  try {
    dbVerify = H.verifyDb(ctx.dbPath);
  } catch (error) {
    problem(`the installed database cannot be verified: ${error.message}`);
  }
  if (!(dbVerify.integrity.length === 1 && dbVerify.integrity[0] === "ok") || dbVerify.foreign_key_violations !== 0) {
    problem("the installed database failed integrity verification");
  }
  const expectedNodeId = ledger.source.node_id;
  const liveNodeId = Array.isArray(dbVerify.local_identity) ? dbVerify.local_identity[0] : null;
  if (!expectedNodeId || liveNodeId !== expectedNodeId || dbVerify.local_identity.length !== 1) {
    problem("the installed database identity does not match the operation record");
  }
  if (!ledger.post_verified_db_sha256 || H.fileSha256(ctx.dbPath) !== ledger.post_verified_db_sha256) {
    problem("the live database no longer matches the recorded post-verification baseline");
  }
  const lockState = H.probeInstanceLock(ctx.lockPath);
  if (lockState === "unavailable") {
    problem("flock is unavailable, so the instance lock state cannot be verified");
  }
  if (lockState === "held") {
    let attributable = false;
    const ownership = unitControllable(ctx);
    if (ledger.service_policy && ledger.service?.active === "active" && ownership.owned && H.systemctlAvailable()) {
      const state = H.systemctlState("nexcab.service");
      if (state.active === "active" || state.active === "activating") {
        const mainPid = H.systemctlMainPid("nexcab.service");
        if (mainPid > 0) {
          const holders = H.lockHolderInfo(ctx.lockPath, mainPid);
          attributable = holders.supported === true && holders.related === true;
        }
      }
    }
    if (!attributable) {
      problem("the home instance lock is held by a process that cannot be attributed to the verified managed service");
    }
  }
}

function emitNonRecoverableReadOnly(ctx, options, ledger) {
  if (ledger.phase === "completed") {
    return emit(
      options,
      { tool: H.TOOL, mode: "recover", message: `operation ${ledger.opid} is completed; re-entry is a read-only no-op`, opid: ledger.opid },
      EXIT_OK,
    );
  }
  if (ledger.phase === "needs-manual") {
    return emit(
      options,
      {
        tool: H.TOOL,
        mode: "recover",
        message: `operation ${ledger.opid} needs manual recovery; ${serviceStopStateNote(ctx)} and the scene is preserved:\n${ledger.failure ? ledger.failure.manual_path || ledger.failure.reason : "unknown"}`,
        opid: ledger.opid,
      },
      EXIT_MANUAL,
    );
  }
  if (ledger.phase !== "in-progress") {
    return emit(
      options,
      {
        tool: H.TOOL,
        mode: "recover",
        message: `operation ${ledger.opid} is not resumable (${ledger.phase}); treating the scene as manual; ${serviceStopStateNote(ctx)}`,
        opid: ledger.opid,
      },
      EXIT_MANUAL,
    );
  }
  return null;
}

function runRecover(options) {
  const hint = H.WINDOWS ? leaseHint(options) : resolveContext(options, { requireInstall: false });
  const stateDirExists = fs.existsSync(hint.stateDir);
  if (!stateDirExists) {
    return emit(options, { tool: H.TOOL, mode: "recover", message: "no upgrade operation is recorded; nothing to recover" }, EXIT_OK);
  }
  // Classify terminal states before opening any lock file.
  const initial = loadLedger(hint);
  if (initial === undefined) {
    fail(EXIT_REJECTED, "the upgrade ledger exists but cannot be parsed; treat the scene as unknown");
  }
  if (initial === null) {
    return emit(options, { tool: H.TOOL, mode: "recover", message: "no upgrade operation is recorded; nothing to recover" }, EXIT_OK);
  }
  const early = emitNonRecoverableReadOnly(hint, options, initial);
  if (early !== null) return early;

  const upgradeLease = acquireUpgradeLock(hint);
  let ctx = hint;
  try {
    if (H.WINDOWS) ctx = resolveContext(options, { requireInstall: false });
    const ledger = loadLedger(ctx);
    if (ledger === undefined) {
      fail(EXIT_REJECTED, "the upgrade ledger exists but cannot be parsed; treat the scene as unknown");
    }
    if (ledger === null) {
      return emit(options, { tool: H.TOOL, mode: "recover", message: "no upgrade operation is recorded; nothing to recover" }, EXIT_OK);
    }
    const raced = emitNonRecoverableReadOnly(ctx, options, ledger);
    if (raced !== null) return raced;
    const switchedEvidence =
      Boolean(ledger.commit_point_at || ledger.steps.switched || ledger.steps.verified || ledger.steps.completed) ||
      Number(ledger.switch_progress || 0) > 0 ||
      Boolean(
        (ledger.artifacts &&
          ((ledger.artifacts.old_program && fs.existsSync(ledger.artifacts.old_program)) ||
            (ledger.artifacts.pre_db && fs.existsSync(ledger.artifacts.pre_db)) ||
            (ledger.artifacts.pre_config && fs.existsSync(ledger.artifacts.pre_config)))),
      );
    if (switchedEvidence) {
      if (stepDone(ledger, "verified")) {
        verifyVerifiedCompletionReadOnly(ctx, ledger);
        completeUpgrade(ctx, ledger);
        return emit(
          options,
          {
            tool: H.TOOL,
            mode: "recover",
            message: `the verified result of operation ${ledger.opid} was confirmed read-only; completed was recorded without touching files or service`,
            opid: ledger.opid,
          },
          EXIT_OK,
        );
      }
      const stopInfo = stopForManualRecovery(ctx, ledger);
      const detail = `the operation was interrupted during or after the switch and before a verified result was recorded; no automatic completion, verification, rollback or cleanup is performed; ${stopInfo}; the new database and backup are preserved for manual recovery`;
      markNeedsManual(ctx, ledger, "switched", detail);
      fail(EXIT_MANUAL, detail);
    }
    // Pre-switch resume only (preflight/stopped/backed-up/prepared/migrated).
    resumeOperationPreSwitch(ctx, ledger);
    return emit(
      options,
      { tool: H.TOOL, mode: "recover", message: `operation ${ledger.opid} resumed through the pre-switch steps and completed`, opid: ledger.opid },
      EXIT_OK,
    );
  } catch (error) {
    const ledger = loadLedger(ctx);
    if (ledger?.phase === "in-progress") markNeedsManual(ctx, ledger, "recover", error.message);
    if (options.json) console.log(JSON.stringify({ tool: H.TOOL, mode: "recover", message: error.message }, null, 2));
    else console.error(`${H.TOOL}: ${error.message}`);
    return EXIT_MANUAL;
  } finally {
    releaseUpgradeLock(upgradeLease);
  }
}

// Resume only the deterministic pre-switch steps (preflight, stopped,
// backed-up, prepared, migrated). A backup step that was interrupted or
// whose directory already exists is never rebuilt or resampled. A package
// that declares a migration without a recorded migrated result refuses
// before any step can rewrite or delete staging: the migration driver is
// never re-run and staging structure is never trusted as completion. Once all
// pre-switch steps are complete, the normal forward switch and verification
// run once. A crash after the switch intent is handled by the caller as
// manual recovery.
function resumeOperationPreSwitch(ctx, ledger) {
  const opid = ledger.opid;
  const archivePath = ledger.target && ledger.target.archive_path;
  const expected = ledger.target && ledger.target.archive_sha256;
  if (!archivePath || !expected) {
    fail(EXIT_BLOCKED, "the recorded target archive is unavailable; the operation cannot be resumed safely");
  }
  const workDir = createWorkDirectory("nexcab-upgrade-recover-");
  let bpkg = null;
  let instanceHolder = null;
  try {
    const stat = fs.lstatSync(archivePath, { throwIfNoEntry: false });
    if (!stat || stat.isSymbolicLink() || !stat.isFile()) {
      fail(EXIT_BLOCKED, "the recorded target archive is unavailable; the operation cannot be resumed safely");
    }
    const archiveCopy = path.join(workDir, H.WINDOWS ? "archive.zip" : "archive.tar.gz");
    copyControlledArchive(archivePath, archiveCopy);
    if (H.fileSha256(archiveCopy) !== expected) {
      fail(EXIT_REJECTED, "the recorded target archive digest no longer matches; refusing to resume");
    }
    bpkg = H.extractVerifiedPackage(archiveCopy, workDir);
    if (bpkg.manifest.version !== (ledger.target && ledger.target.version)) {
      fail(EXIT_REJECTED, "the target package version does not match the recorded operation");
    }
    const migrationDeclared = Boolean(
      bpkg.manifest && bpkg.manifest.upgrade && bpkg.manifest.upgrade.migration,
    );
    if (migrationDeclared && !stepDone(ledger, "migrated")) {
      fail(
        EXIT_MANUAL,
        "the target package declares a migration but the migrated result is not recorded in the operation ledger; recovery refuses before touching staging and does not re-run the config transform or migration driver; all staging, original files, backup and ledger evidence are preserved for manual recovery",
      );
    }
    if (!ledger.service || typeof ledger.service_policy !== "boolean" || !ledger.backup_dir ||
        !ledger.steps.preflight || (ledger.steps.migrated && !stepDone(ledger, "prepared")) ||
        (ledger.steps.prepared && !stepDone(ledger, "backed-up")) ||
        (ledger.steps["backed-up"] && !stepDone(ledger, "stopped")) ||
        (ledger.steps.stopped && !stepDone(ledger, "preflight")) ||
        Object.keys(ledger.steps).some((name) => !H.STEP_NAMES.includes(name) ||
          (ledger.steps[name].result_at && !stepDone(ledger, name))) ||
        (stepDone(ledger, "migrated") && ledger.steps.migrated.outcome !== (migrationDeclared ? "ok" : "skipped"))) {
      fail(EXIT_MANUAL, "inconsistent step evidence; manual recovery required");
    }
    if (!stepDone(ledger, "backed-up") && (ledger.steps["backed-up"] || ledger.backup_manifest_sha256 || ledger.pre_cutover_db_sha256 || ledger.pre_cutover_db_digest)) {
      fail(EXIT_MANUAL, "the backup step was interrupted; no automatic rebuild or resampling; manual recovery required");
    }
    const preflight = preflightChecks(ctx, bpkg, opid, ledger);
    if (ledger.source.version !== preflight.sourceVersion || ledger.source.node_id !== preflight.nodeId ||
        ledger.source.db_user_version !== preflight.dbInfo.user_version || ledger.backup_dir !== preflight.backupDir ||
        ledger.target.schema_to !== (preflight.upgradeDeclaration?.schema?.to ?? preflight.dbInfo.user_version) ||
        preflight.service.active === "active") {
      fail(EXIT_MANUAL, "source, target or stopped state cannot be confirmed; manual recovery required");
    }
    preflight.service = ledger.service;
    if (!stepDone(ledger, "preflight")) stepResult(ctx, ledger, "preflight", "ok", "preflight rechecked");
    instanceHolder = acquireInstanceLock(ctx);
    recheckWindowsSource(ctx, preflight);
    if (!stepDone(ledger, "stopped")) stepResult(ctx, ledger, "stopped", "ok", "instance verified stopped");
    if (!stepDone(ledger, "backed-up")) {
      stepIntent(ctx, ledger, "backed-up");
      stepResult(ctx, ledger, "backed-up", "ok", takeBackup(ctx, ledger, preflight));
    } else {
      try {
        verifyBackupTree(ctx, ledger);
      } catch (error) {
        fail(EXIT_MANUAL, `backup failed verification: ${error.message}; no automatic rebuild or resampling`);
      }
    }

    let staging = {
      programStage: ledger.artifacts.program_stage,
      dbStage: ledger.artifacts.db_stage,
      configStage: ledger.artifacts.config_stage,
    };
    if (!stepDone(ledger, "prepared")) {
      if (ledger.steps.prepared) {
        if (!ledger.target.program_files) fail(EXIT_MANUAL, "incomplete prepared staging evidence; manual recovery required");
        verifyStagedInputs(ctx, ledger, preflight, staging, bpkg, { prepared: true });
        stepResult(ctx, ledger, "prepared", "ok", "existing staging verified");
      } else if (ledger.target.program_files || Object.values(staging).some(Boolean)) {
        fail(EXIT_MANUAL, "staging exists without prepared intent; manual recovery required");
      } else {
        stepIntent(ctx, ledger, "prepared");
        staging = prepareStaging(ctx, ledger, bpkg, preflight);
        stepResult(ctx, ledger, "prepared", "ok", "staging prepared during recovery");
      }
    }

    if (!stepDone(ledger, "migrated")) {
      stepResult(ctx, ledger, "migrated", "skipped", "same-format replacement declares no migration");
    }

    stepIntent(ctx, ledger, "switched");
    switchOver(ctx, ledger, preflight, staging, bpkg);
    releaseInstanceLock(instanceHolder);
    instanceHolder = null;
    if (!waitForInstanceLockReleased(ctx.lockPath)) {
      fail(
        EXIT_MANUAL,
        "the home instance lock did not release after the cutover; refusing to start the verification daemon; the scene is preserved for manual recovery",
      );
    }
    stepIntent(ctx, ledger, "verified");
    verifyUpgrade(ctx, ledger, preflight);
    completeUpgrade(ctx, ledger);
  } finally {
    releaseInstanceLock(instanceHolder);
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

module.exports = {
  runUpgrade,
  runStatus,
  runRecover,
  runRestoreBackup,
  // Test-only surface for scripts/test-upgrade.js: the verification and
  // restore internals are exercised directly by the fault-matrix unit tests
  // with stubbed systemctl scenes and stub daemon scripts. These exports add
  // no production entry point and no behavior switch; the production flows
  // only use the four entry points above.
  __test: {
    verifyUpgrade,
    stopUserService,
    restoreToNewRoot,
    evaluateSpaceBudget,
    resolveContext,
    newLedger,
    preflightChecks,
    takeBackup,
    prepareStaging,
    migrateStaging,
    stepIntent,
    stepResult,
    saveLedger,
    parseGatewayAddress,
    listenerPids,
  },
};
