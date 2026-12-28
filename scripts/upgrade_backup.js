"use strict";
const fs = require("node:fs");
const path = require("node:path");

const H = require("./upgrade.js");
const {
  BACKUP_OWNER_FILE,
  DB_SIDECARS,
  migrationDbCompanionProblem,
  backupMetadataMap,
  validModeString,
  permissionDigest,
} = require("./upgrade_evidence.js");
const {
  EXIT_REJECTED,
  EXIT_BLOCKED,
  EXIT_MANUAL,
  now,
  fail,
  copyFilePreservingMode,
  copyTree,
  createPrivateDirectory,
  privateMode,
  readJsonFile,
  canonicalForCheck,
  saveLedger,
} = require("./upgrade_common.js");

// Create a fresh, completed backup for this operation. The backup directory
// must not exist: an existing directory (even an incomplete one) is never
// overwritten, rewritten, recursively deleted or rebuilt. The source
// database baseline is persisted in the ledger before any backup metadata is
// published, so an interruption during the backup step leaves clear evidence
// for manual handling instead of silently resampling the live database.
function takeBackup(ctx, ledger, preflight) {
  const backupDir = preflight.backupDir;
  const opid = ledger.opid;
  if (fs.existsSync(backupDir) || fs.lstatSync(backupDir, { throwIfNoEntry: false }) !== undefined) {
    fail(
      EXIT_REJECTED,
      `the backup directory already exists; refusing to overwrite, delete or rebuild it: ${backupDir}`,
    );
  }
  if (!ctx.dbPath || !fs.existsSync(ctx.dbPath)) {
    fail(EXIT_MANUAL, "the live database is missing; the source baseline cannot be recorded and no backup was created");
  }
  const problem = migrationDbCompanionProblem(ctx);
  if (problem) fail(EXIT_MANUAL, problem);
  let sourceBaseline;
  try {
    sourceBaseline = {
      sha256: H.fileSha256(ctx.dbPath),
      digest: H.dbContentDigest(ctx.dbPath).sha256,
    };
  } catch (error) {
    fail(EXIT_MANUAL, `the live database cannot be sampled for the source baseline: ${error.message}; no backup was created`);
  }
  const backupParent = path.dirname(backupDir);
  fs.mkdirSync(backupParent, { recursive: true, mode: 0o700 });
  try {
    // Exclusive creation of the final backup directory: a concurrent
    // operation that created the same target must be rejected without
    // touching any existing file, mode or ownership marker.
    createPrivateDirectory(backupDir);
  } catch (error) {
    if (error && error.code === "EEXIST") {
      fail(
        EXIT_REJECTED,
        `the backup directory already exists; refusing to overwrite, delete or rebuild it: ${backupDir}`,
      );
    }
    fail(EXIT_BLOCKED, `cannot create the backup directory: ${error ? error.message : "unknown error"}; the backup was not created`);
  }
  fs.chmodSync(backupDir, 0o700);
  ledger.pre_cutover_db_sha256 = sourceBaseline.sha256;
  ledger.pre_cutover_db_digest = sourceBaseline.digest;
  saveLedger(ctx, ledger);
  // The ownership marker proves only which operation owns the directory; it
  // never substitutes for the published metadata or proves completion.
  H.atomicWriteJson(path.join(backupDir, BACKUP_OWNER_FILE), {
    opid,
    tool: H.TOOL,
    created_at: now(),
  });
  fs.mkdirSync(path.join(backupDir, "home", "identity"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(backupDir, "home", "services"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(backupDir, "home", "data"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(backupDir, "program"), { recursive: true, mode: 0o700 });

  const files = [];
  const collect = (records, prefix) => {
    for (const record of records) {
      files.push({ ...record, path: `${prefix}/${record.path}` });
    }
  };
  collect(copyTree(path.join(ctx.home, "identity"), path.join(backupDir, "home", "identity")), "home/identity");
  const servicesSource = path.join(ctx.home, "services");
  if (fs.existsSync(servicesSource)) {
    collect(copyTree(servicesSource, path.join(backupDir, "home", "services")), "home/services");
  }
  const configMode = copyFilePreservingMode(ctx.configPath, path.join(backupDir, "home", "config.toml"));
  files.push({
    path: "home/config.toml",
    sha256: H.fileSha256(path.join(backupDir, "home", "config.toml")),
    size: fs.statSync(path.join(backupDir, "home", "config.toml")).size,
    mode: configMode.toString(8).padStart(4, "0"),
  });
  const dbMethod = H.consistentDbBackup(ctx.dbPath, path.join(backupDir, "home", "data", "nexcab.sqlite"));
  const dbBackupPath = path.join(backupDir, "home", "data", "nexcab.sqlite");
  fs.chmodSync(dbBackupPath, 0o600);
  const dbBackupSha = H.fileSha256(dbBackupPath);
  files.push({
    path: "home/data/nexcab.sqlite",
    sha256: dbBackupSha,
    size: fs.statSync(dbBackupPath).size,
    mode: "0600",
  });
  collect(copyTree(ctx.programDir, path.join(backupDir, "program")), "program");

  const metadata = {
    opid,
    created_at: now(),
    source_version: preflight.sourceVersion,
    target_version: preflight.targetVersion,
    db_user_version: preflight.dbInfo.user_version,
    db_application_id: preflight.dbInfo.application_id,
    node_id: preflight.nodeId,
    db_backup_method: dbMethod,
    prefix: ctx.prefix,
    home: ctx.home,
    program_dir: ctx.programDir,
    db_mode: privateMode(ctx.dbPath),
    config_mode: configMode.toString(8).padStart(4, "0"),
    files,
  };
  metadata.permission_digest = permissionDigest(metadata);
  // Publishing metadata.json is the single completion point of the backup;
  // it is written atomically and never rewritten afterwards.
  const manifest = path.join(backupDir, "metadata.json");
  H.atomicWriteJson(manifest, metadata, { exclusive: true });
  ledger.backup_manifest_sha256 = H.fileSha256(manifest);
  verifyBackupTree(ctx, ledger);
  return backupDir;
}

// One published manifest for backup, pre-switch resume and isolated restore.
function readBackup(backupDir) {
  const backupStat = fs.lstatSync(backupDir);
  if (backupStat.isSymbolicLink() || !backupStat.isDirectory()) {
    fail(EXIT_REJECTED, `the backup path is not a plain directory: ${backupDir}`);
  }
  if (privateMode(backupDir) !== "0700") {
    fail(EXIT_REJECTED, `the backup directory is not owner-only (0700): ${backupDir}`);
  }
  const metadataPath = path.join(backupDir, "metadata.json");
  if (!fs.existsSync(metadataPath) || fs.lstatSync(metadataPath).isSymbolicLink() || !fs.statSync(metadataPath).isFile()) {
    fail(EXIT_REJECTED, "the backup metadata is missing or unsafe");
  }
  let metadata;
  try {
    metadata = readJsonFile(metadataPath);
  } catch (error) {
    fail(EXIT_REJECTED, `the backup metadata cannot be read: ${error.message}`);
  }
  validateBackup(backupDir, metadata);
  return metadata;
}

// Validate a published backup before using it as the source of an isolated
// new-root restore. This is independent from the current installation and its
// ledger: ownership, metadata self-digests, file digests/modes, database
// integrity/identity/schema and the permission binding must all be intact.
function validateBackup(backupDir, metadata) {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    fail(EXIT_REJECTED, "the backup metadata is malformed");
  }
  if (typeof metadata.opid !== "string" || !metadata.opid) {
    fail(EXIT_REJECTED, "the backup metadata has no operation id");
  }
  if (!/^\d+\.\d+\.\d+$/.test(metadata.source_version)) {
    fail(EXIT_REJECTED, "the backup metadata has no source version");
  }
  if (!validModeString(metadata.db_mode) || !validModeString(metadata.config_mode)) {
    fail(EXIT_REJECTED, "the backup metadata has invalid file modes");
  }
  if (!metadata.permission_digest || metadata.permission_digest !== permissionDigest(metadata)) {
    fail(EXIT_REJECTED, "the backup permission metadata digest does not match the recorded modes");
  }
  const ownerPath = path.join(backupDir, BACKUP_OWNER_FILE);
  if (!fs.existsSync(ownerPath) || !fs.lstatSync(ownerPath).isFile()) {
    fail(EXIT_REJECTED, "the backup ownership marker is missing or unsafe");
  }
  let owner;
  try {
    owner = readJsonFile(ownerPath);
  } catch {
    fail(EXIT_REJECTED, "the backup ownership marker cannot be read");
  }
  if (!owner || owner.opid !== metadata.opid) {
    fail(EXIT_REJECTED, "the backup ownership marker does not match the backup metadata operation id");
  }
  const metadataMap = backupMetadataMap(metadata);
  const rootCanonical = canonicalForCheck(backupDir);
  for (const [relative, entry] of metadataMap.entries()) {
    if (
      !relative ||
      relative.startsWith("/") ||
      relative.includes("\\") ||
      relative.split("/").some((part) => !part || part === "." || part === "..") ||
      /[\x00-\x1f]/.test(relative)
    ) {
      fail(EXIT_REJECTED, `unsafe path in backup metadata: ${relative}`);
    }
    if (
      !relative.startsWith("program/") &&
      !relative.startsWith("home/identity/") &&
      !relative.startsWith("home/services/") &&
      relative !== "home/config.toml" &&
      relative !== "home/data/nexcab.sqlite"
    ) {
      fail(EXIT_REJECTED, `backup metadata lists an unexpected restore path: ${relative}`);
    }
    const full = path.join(backupDir, relative);
    const fullCanonical = canonicalForCheck(full);
    if (fullCanonical !== path.join(rootCanonical, relative) || !fullCanonical.startsWith(`${rootCanonical}${path.sep}`)) {
      fail(EXIT_REJECTED, `backup file escapes the backup directory: ${relative}`);
    }
    if (!fs.existsSync(full) || fs.lstatSync(full).isSymbolicLink() || !fs.statSync(full).isFile()) {
      fail(EXIT_REJECTED, `backup file missing or unsafe: ${relative}`);
    }
    const stats = fs.statSync(full);
    if (stats.size !== entry.size || H.fileSha256(full) !== entry.sha256) {
      fail(EXIT_REJECTED, `backup file failed verification: ${relative}`);
    }
    if (!validModeString(entry.mode) || privateMode(full) !== entry.mode) {
      fail(EXIT_REJECTED, `backup file mode mismatch for ${relative}`);
    }
  }
  const dbEntry = metadataMap.get("home/data/nexcab.sqlite");
  if (!dbEntry) fail(EXIT_REJECTED, "the backup metadata does not list the database file");
  const configEntry = metadataMap.get("home/config.toml");
  if (!configEntry) fail(EXIT_REJECTED, "the backup metadata does not list the config file");
  if (configEntry.mode !== metadata.config_mode) {
    fail(EXIT_REJECTED, "the backup config mode does not match the metadata config mode");
  }
  if (dbEntry.mode !== "0600" || metadata.db_mode !== "0600") {
    fail(EXIT_REJECTED, "the backup database mode does not match the metadata database mode");
  }
  const backupDb = path.join(backupDir, "home", "data", "nexcab.sqlite");
  for (const name of [H.WINDOWS ? "program/bin/nexcab.exe" : "program/bin/nexcab", H.WINDOWS ? "program/bin/nexcabd.exe" : "program/bin/nexcabd", "home/identity/node_key"]) {
    if (!metadataMap.has(name)) fail(EXIT_REJECTED, `backup missing required file: ${name}`);
  }
  const info = H.dbInfo(backupDb);
  if (info.user_version !== 1 || info.user_version !== metadata.db_user_version ||
      info.application_id !== H.APPLICATION_ID || info.application_id !== metadata.db_application_id ||
      info.write_version !== 1 || info.read_version !== 1 ||
      DB_SIDECARS.some((suffix) => fs.lstatSync(backupDb + suffix, { throwIfNoEntry: false }))) {
    fail(EXIT_REJECTED, "backup database schema, application id or companion files are unsafe");
  }
  let dbVerify;
  try {
    dbVerify = H.verifyDb(backupDb);
  } catch (error) {
    fail(EXIT_REJECTED, `the backup database cannot be verified: ${error.message}`);
  }
  if (!(dbVerify.integrity.length === 1 && dbVerify.integrity[0] === "ok")) {
    fail(EXIT_REJECTED, "the backup database failed integrity_check");
  }
  if (dbVerify.foreign_key_violations !== 0) {
    fail(EXIT_REJECTED, "the backup database failed foreign_key_check");
  }
  if (!dbVerify.indexes.includes("tcp_mappings_port_unique")) fail(EXIT_REJECTED, "the backup database is missing the TCP mapping port index");
  for (const table of H.V1_TABLES) {
    if (!dbVerify.tables.includes(table)) {
      fail(EXIT_REJECTED, `the backup database is missing table ${table}`);
    }
  }
  if (!(Array.isArray(dbVerify.local_identity) && dbVerify.local_identity.length === 1 && dbVerify.local_identity[0] === metadata.node_id)) {
    fail(EXIT_REJECTED, "the backup identity does not match the recorded node id");
  }
}

function verifyBackupTree(ctx, ledger) {
  const dir = ledger.backup_dir;
  const metadata = readBackup(dir);
  if (metadata.opid !== ledger.opid || metadata.prefix !== ctx.prefix || metadata.home !== ctx.home ||
      metadata.source_version !== ledger.source.version || metadata.target_version !== ledger.target.version ||
      metadata.node_id !== ledger.source.node_id || metadata.db_user_version !== ledger.source.db_user_version ||
      H.fileSha256(path.join(dir, "metadata.json")) !== ledger.backup_manifest_sha256 ||
      H.dbContentDigest(path.join(dir, "home/data/nexcab.sqlite")).sha256 !== ledger.pre_cutover_db_digest) {
    fail(EXIT_MANUAL, "backup failed verification against the recorded operation and source baseline");
  }
  return metadata;
}

module.exports = { takeBackup, readBackup, verifyBackupTree };
