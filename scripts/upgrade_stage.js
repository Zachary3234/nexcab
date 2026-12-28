"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const H = require("./upgrade.js");
const { DB_SIDECARS } = require("./upgrade_evidence.js");
const {
  EXIT_BLOCKED,
  fail,
  copyFilePreservingMode,
  createPrivateDirectory,
  ensurePrivateDirectory,
  fileDigestMap,
  saveLedger,
  stepResult,
} = require("./upgrade_common.js");

// --- staging, migration ---------------------------------------------------------

const PROGRAM_FILES = H.WINDOWS ? [
  ["bin/nexcab.exe", "bin/nexcab.exe"],
  ["bin/nexcabd.exe", "bin/nexcabd.exe"],
  ["service/nexcab-service.ps1", "nexcab-service.ps1"],
  ["service/diagnose.ps1", "diagnose.ps1"],
  ["service/common.ps1", "common.ps1"],
  ["NexCabService.cs", "NexCabService.cs"],
  ["manifest.json", "manifest.json"],
] : [
  ["bin/nexcab", "bin/nexcab"],
  ["bin/nexcabd", "bin/nexcabd"],
  ["service/nexcab-service.sh", "nexcab-service.sh"],
  ["service/diagnose.sh", "diagnose.sh"],
  ["manifest.json", "manifest.json"],
];

function stagingPaths(ctx, opid) {
  const programStage = H.WINDOWS ? `${ctx.prefix}.stage-${opid}` : path.join(ctx.prefix, "lib", `.nexcab-upgrade-program-${opid}`);
  const dbStage = path.join(ctx.dataDir, `.nexcab-upgrade-${opid}.sqlite`);
  const configStage = path.join(ctx.home, `.nexcab-upgrade-${opid}.toml`);
  return { programStage, dbStage, configStage };
}

function migrationProcessOptions(ctx, opid) {
  if (!H.WINDOWS) return {};
  const cwd = path.join(ctx.stateDir, `.driver-${opid}`);
  ensurePrivateDirectory(cwd);
  return {
    cwd,
    env: {
      SystemRoot: process.env.SystemRoot,
      PATH: path.join(process.env.SystemRoot, "System32"),
      TMP: cwd,
      TEMP: cwd,
      PYTHONNOUSERSITE: "1",
      PYTHONDONTWRITEBYTECODE: "1",
    },
  };
}

function migrationPython() {
  if (!H.WINDOWS) return H.PYTHON;
  const detected = spawnSync(H.PYTHON, ["-I", "-c", "import sys; print(sys.executable)"], {
    encoding: "utf8", timeout: 10000,
  });
  const executable = detected.stdout?.trim();
  if (detected.status !== 0 || !executable || !path.isAbsolute(executable)) fail(EXIT_BLOCKED, "Cannot resolve the Windows Python interpreter");
  return executable;
}

function prepareStaging(ctx, ledger, bpkg, preflight) {
  const opid = ledger.opid;
  const { programStage, dbStage, configStage } = stagingPaths(ctx, opid);
  for (const target of [programStage, dbStage, configStage, ...DB_SIDECARS.map((suffix) => dbStage + suffix)]) {
    if (fs.lstatSync(target, { throwIfNoEntry: false })) fail(H.EXIT_MANUAL, `pre-existing staging path: ${target}`);
  }
  ledger.artifacts.program_stage = programStage;
  ledger.artifacts.db_stage = dbStage;
  saveLedger(ctx, ledger);

  // Program staging mirrors the installer layout exactly. The package keeps
  // the service scripts at its root; the installed program directory keeps
  // them under service/. Map [staged relative, package relative].
  createPrivateDirectory(programStage);
  fs.mkdirSync(path.join(programStage, "bin"), { mode: 0o755 });
  fs.mkdirSync(path.join(programStage, "service"), { mode: 0o755 });
  for (const [stagedRelative, packageRelative] of PROGRAM_FILES) {
    const source = path.join(bpkg.dir, packageRelative);
    if (!fs.existsSync(source)) fail(EXIT_BLOCKED, `the target package is missing ${packageRelative}`);
    const mode = copyFilePreservingMode(source, path.join(programStage, stagedRelative));
    if (stagedRelative.startsWith("bin/") || stagedRelative.startsWith("service/")) {
      if (mode !== 0o755) fs.chmodSync(path.join(programStage, stagedRelative), 0o755);
    }
  }
  const recordLines = H.installRecordText(ctx.prefix, ctx.home, preflight.targetVersion, ctx.record?.SERVICE);
  fs.writeFileSync(path.join(programStage, ".nexcab-install.env"), recordLines, { mode: 0o644 });
  fs.chmodSync(path.join(programStage, ".nexcab-install.env"), 0o644);
  if (H.WINDOWS && preflight.service.ownership === "owned") {
    const framework = path.join(process.env.SystemRoot, "Microsoft.NET", "Framework64", "v4.0.30319");
    const wrapper = path.join(programStage, "NexCabService.exe");
    const compile = spawnSync(path.join(framework, "csc.exe"), [
      "/target:exe", `/reference:${path.join(framework, "System.dll")}`,
      `/reference:${path.join(framework, "System.ServiceProcess.dll")}`,
      `/out:${wrapper}`, path.join(programStage, "NexCabService.cs"),
    ], { encoding: "utf8", timeout: 60000 });
    if (compile.status !== 0 || !fs.existsSync(wrapper)) fail(EXIT_BLOCKED, "Windows service wrapper compilation failed");
  }
  ledger.target.program_files = fileDigestMap(programStage);
  // Re-verify the staged binaries against the package digest list.
  for (const [relative] of PROGRAM_FILES.filter(([name]) => name.startsWith("bin/"))) {
    if (ledger.target.program_files[relative] !== (bpkg.manifest.files.find((entry) => entry.path === relative) || {}).sha256) {
      fail(EXIT_BLOCKED, `staged binary ${relative} failed re-verification`);
    }
  }

  // Database staging: a consistent copy under the held instance lock.
  H.consistentDbBackup(ctx.dbPath, dbStage);
  fs.chmodSync(dbStage, 0o600);

  // Config staging only when the declaration transforms it.
  const declaration = preflight.upgradeDeclaration;
  const transform = declaration && declaration.config && declaration.config.transform;
  if (transform) {
    const configOriginSha256 = H.fileSha256(ctx.configPath);
    const configMode = copyFilePreservingMode(ctx.configPath, configStage);
    const transformPath = path.join(ctx.stateDir, `.transform-${opid}.py`);
    fs.writeFileSync(transformPath, transform, { flag: "wx", mode: 0o600 });
    fs.chmodSync(transformPath, 0o600);
    const result = spawnSync(migrationPython(), [transformPath, configStage], {
      encoding: "utf8",
      timeout: 60000,
      ...migrationProcessOptions(ctx, opid),
    });
    if (result.status !== 0) {
      const detail = (result.stderr || "").trim().slice(0, 400);
      fail(EXIT_BLOCKED, `the declared config transform failed; the original config is untouched and the staged copy is preserved for inspection${detail ? `: ${detail}` : ""}`);
    }
    const parsed = H.configParse(configStage);
    const expect = declaration.config.expect || null;
    if (expect) {
      for (const key of expect.root_keys || []) {
        if (!parsed.root_keys.includes(key)) {
          fail(EXIT_BLOCKED, `the transformed config is missing the declared root key ${key}; the staged copy is preserved for inspection`);
        }
      }
    }
    ledger.artifacts.config_stage = configStage;
    ledger.artifacts.config_mode = configMode.toString(8).padStart(4, "0");
    ledger.artifacts.config_origin_sha256 = configOriginSha256;
    ledger.artifacts.config_stage_sha256 = H.fileSha256(configStage);
  }
  saveLedger(ctx, ledger);
  return { programStage, dbStage, configStage };
}

// Independent validation of a migrated staged copy. Throws UpgradeError
// without touching the file; callers preserve the staged copy on failure.
function validateMigratedStaging(ledger, preflight, staging) {
  const declaration = preflight.upgradeDeclaration;
  const migration = declaration && declaration.migration;
  if (!migration) return null;
  const expectedVersion = Number(declaration.schema.to);
  if (!staging.dbStage || !fs.existsSync(staging.dbStage)) {
    fail(EXIT_BLOCKED, "post-migration validation failed: the staged database is missing");
  }
  const dbInfo = H.dbInfo(staging.dbStage);
  if (dbInfo.application_id !== H.APPLICATION_ID || dbInfo.write_version !== 1 || dbInfo.read_version !== 1) {
    fail(EXIT_BLOCKED, "post-migration database application id or journal mode changed");
  }
  if (dbInfo.user_version !== expectedVersion) {
    fail(EXIT_BLOCKED, `post-migration schema check failed: user_version is ${dbInfo.user_version}, expected ${expectedVersion}`);
  }
  const dbVerify = H.verifyDb(staging.dbStage);
  if (!(dbVerify.integrity.length === 1 && dbVerify.integrity[0] === "ok")) {
    fail(EXIT_BLOCKED, `post-migration integrity_check failed: ${dbVerify.integrity.join(",")}`);
  }
  if (dbVerify.foreign_key_violations !== 0) {
    fail(EXIT_BLOCKED, "post-migration foreign_key_check reported violations");
  }
  for (const table of H.V1_TABLES) {
    if (!dbVerify.tables.includes(table)) {
      fail(EXIT_BLOCKED, `post-migration structure check failed: table ${table} is missing`);
    }
  }
  if (!dbVerify.indexes.includes("tcp_mappings_port_unique")) {
    fail(EXIT_BLOCKED, "post-migration structure check failed: the TCP mapping port index is missing");
  }
  if (!(Array.isArray(dbVerify.local_identity) && dbVerify.local_identity.length === 1 && dbVerify.local_identity[0] === preflight.nodeId)) {
    fail(EXIT_BLOCKED, "post-migration identity check failed: local_identity changed");
  }
  // Tables created by the declared migration must exist.
  for (const step of migration.plan) {
    const created = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`]?([A-Za-z0-9_]+)/i.exec(step.sql);
    if (created && !dbVerify.tables.includes(created[1])) {
      fail(EXIT_BLOCKED, `post-migration structure check failed: ${created[1]} declared by the migration is missing`);
    }
  }
  // Protected business tables must be byte-identical to the consistent backup.
  const staged = H.dbContentDigest(staging.dbStage);
  const backup = H.dbContentDigest(path.join(ledger.backup_dir, "home/data/nexcab.sqlite")).tables;
  for (const table of H.PROTECTED_TABLES) {
    const stagedDigest = staged.tables[table];
    const backupDigest = backup[table];
    if (!backupDigest || stagedDigest.sha256 !== backupDigest.sha256 || stagedDigest.rows !== backupDigest.rows) {
      fail(
        EXIT_BLOCKED,
        `post-migration semantic check failed: table ${table} changed during the migration; the original database is untouched`,
      );
    }
  }
  return staged.sha256;
}

function migrateStaging(ctx, ledger, bpkg, preflight, staging) {
  const declaration = preflight.upgradeDeclaration;
  const migration = declaration && declaration.migration;
  if (!migration) {
    stepResult(ctx, ledger, "migrated", "skipped", "same-format replacement declares no migration");
    return;
  }
  const plan = {
    migrations: [
      { version: 1, name: "noop_v1", sql: "", contract: "none" },
      ...migration.plan.map((step) => ({
        version: step.version,
        name: step.name,
        sql: step.sql,
        contract: "none",
      })),
    ],
  };
  const planPath = path.join(bpkg.dir, `.migrate-plan-${ledger.opid}.json`);
  fs.writeFileSync(planPath, JSON.stringify(plan, null, 2) + "\n", { mode: 0o600 });
  fs.chmodSync(planPath, 0o600);
  const driver = path.join(bpkg.dir, migration.driver);
  const pythonDriver = H.WINDOWS && path.extname(driver).toLowerCase() === ".py";
  const args = ["migrate", "--db", staging.dbStage, "--plan", planPath];
  const result = spawnSync(pythonDriver ? migrationPython() : driver, pythonDriver ? [driver, ...args] : args, {
    encoding: "utf8",
    timeout: 120000,
    ...migrationProcessOptions(ctx, ledger.opid),
  });
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || "").trim().slice(0, 400);
    fail(
      EXIT_BLOCKED,
      `the migration failed; the original database is untouched and the staged copy is preserved for inspection${detail ? `: ${detail}` : ""}`,
    );
  }

  // Publish both digests and the successful migration result in one save.
  ledger.post_migration_db_digest = validateMigratedStaging(ledger, preflight, staging);
  ledger.post_migration_db_sha256 = H.fileSha256(staging.dbStage);
  stepResult(ctx, ledger, "migrated", "ok", `schema ${declaration.schema.from} -> ${declaration.schema.to}`);
}

module.exports = {
  PROGRAM_FILES,
  stagingPaths,
  prepareStaging,
  validateMigratedStaging,
  migrateStaging,
};
