"use strict";
const fs = require("node:fs");

const H = require("./upgrade.js");
const {
  EXIT_REJECTED,
  fail,
  privateMode,
} = require("./upgrade_common.js");

// --- backup --------------------------------------------------------------------

const BACKUP_OWNER_FILE = ".backup-owner.json";

function validModeString(mode) {
  return typeof mode === "string" && /^[0-7]{4}$/.test(mode);
}

// Permission metadata is part of the backup identity: a stable digest over
// the source database/config modes and every recorded backup file path+mode.
// It is recorded in metadata.json so a tampered mode field alone cannot pass
// verification or change the restored permissions.
function permissionDigest(metadata) {
  const fileModes = (metadata.files || [])
    .map((entry) => ({ path: entry.path, mode: entry.mode }))
    .sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  return H.sha256(
    JSON.stringify({
      db_mode: metadata.db_mode,
      config_mode: metadata.config_mode,
      files: fileModes,
    }),
  );
}

function backupMetadataMap(metadata) {
  const map = new Map();
  for (const entry of metadata.files || []) {
    if (!entry || typeof entry.path !== "string") fail(EXIT_REJECTED, "invalid backup file entry");
    if (map.has(entry.path)) {
      fail(EXIT_REJECTED, `backup metadata lists a duplicate path: ${entry.path}`);
    }
    map.set(entry.path, entry);
  }
  return map;
}

// SQLite companion files of the main database. A present companion file is
// evidence of possible writes even when the main database digest is
// unchanged: SQLite may keep committed writes only in the WAL without
// touching the main file, and a leftover journal is the residue of an
// interrupted transaction.
const DB_SIDECARS = ["-wal", "-shm", "-journal"];

function checkMigrationSourceBaseline(dbPath, ledger, label) {
  if (!dbPath || !fs.existsSync(dbPath)) return `${label} is missing`;
  let stat;
  try {
    stat = fs.lstatSync(dbPath);
  } catch (error) {
    return `${label} cannot be inspected: ${error.message}`;
  }
  if (!stat.isFile() || privateMode(dbPath) !== "0600") return `${label} is missing or unsafe`;
  const baseline = ledger.pre_cutover_db_sha256;
  if (!baseline) return "the operation ledger has no recorded pre-cutover database baseline";
  if (H.fileSha256(dbPath) !== baseline) {
    return `${label} digest changed after the backup baseline was recorded (new writes committed before the cutover)`;
  }
  if (H.dbContentDigest(dbPath).sha256 !== ledger.pre_cutover_db_digest ||
      H.dbInfo(dbPath).user_version !== ledger.source.db_user_version) {
    return `${label} content digest or schema changed after the backup baseline was recorded`;
  }
  return null;
}

function migrationDbCompanionProblem(ctx) {
  const companions = DB_SIDECARS.filter((suffix) => fs.lstatSync(`${ctx.dbPath}${suffix}`, { throwIfNoEntry: false }));
  if (companions.length > 0) {
    return `database companion file(s) ${companions.join(", ")} are present; the source database has pending or new writes`;
  }
  return null;
}

module.exports = {
  BACKUP_OWNER_FILE,
  validModeString,
  permissionDigest,
  backupMetadataMap,
  DB_SIDECARS,
  checkMigrationSourceBaseline,
  migrationDbCompanionProblem,
};
