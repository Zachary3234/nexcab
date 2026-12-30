"use strict";

const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

function assertNoCompanions(file) {
  for (const suffix of ["-journal", "-wal", "-shm"]) {
    const companion = file + suffix;
    if (fs.lstatSync(companion, { throwIfNoEntry: false })) {
      throw new Error(`unexpected database companion: ${companion}`);
    }
  }
}

function readDatabaseHeader(file) {
  const header = Buffer.alloc(100);
  const fd = fs.openSync(file, "r");
  try {
    if (fs.readSync(fd, header, 0, header.length, 0) !== header.length
        || header.toString("ascii", 0, 16) !== "SQLite format 3\0") {
      throw new Error(`invalid SQLite header: ${file}`);
    }
  } finally {
    fs.closeSync(fd);
  }
  return {
    write_version: header[18],
    read_version: header[19],
    user_version: header.readInt32BE(60),
  };
}

function withDatabase(file, options, callback) {
  assertNoCompanions(file);
  if (options.readOnly) {
    // Only stopped fixtures may be copied. Node's SQLite can open WAL
    // companions beside a read-only database, so keep it off the source path.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "db-observe-"));
    try {
      const copy = path.join(dir, "snapshot.sqlite");
      fs.copyFileSync(file, copy);
      fs.chmodSync(copy, 0o600);
      assertNoCompanions(file);
      return withDatabase(copy, { ...options, readOnly: false }, (db) => {
        db.exec("PRAGMA query_only = ON");
        return callback(db);
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: false, ...options });
  try {
    db.exec("PRAGMA synchronous = FULL");
    return callback(db);
  } finally {
    db.close();
    assertNoCompanions(file);
  }
}

function dbSnapshot(dbPath, tables) {
  return withDatabase(dbPath, { readOnly: true }, (db) => {
    const result = { node_id: null, tables: {} };
    for (const table of tables) {
      let rows;
      try {
        const statement = db.prepare(`SELECT * FROM "${table}"`);
        statement.setReadBigInts(true);
        rows = statement.all().map(Object.values);
      } catch (error) {
        result.tables[table] = { error: error.message };
        continue;
      }
      const rendered = rows.map((row) => JSON.stringify(row, (_key, value) => {
        if (typeof value === "bigint") return { integer: value.toString() };
        if (typeof value === "number") return { real: Object.is(value, -0) ? "-0" : String(value) };
        if (value instanceof Uint8Array) return { blob: Buffer.from(value).toString("base64") };
        return value;
      })).sort();
      const digest = createHash("sha256").update(rendered.join("\n")).digest("hex");
      result.tables[table] = { rows: rows.length, sha256: digest };
      if (table === "local_identity" && rows.length) result.node_id = rows[0][0];
    }
    return result;
  });
}

function readMarker(dbPath) {
  return withDatabase(dbPath, { readOnly: true }, (db) =>
    db.prepare("SELECT note FROM fixture_upgrade_marker WHERE id = 999").get()?.note ?? "");
}

function encodeProjection(value) {
  if (typeof value === "string") {
    const data = Buffer.from(value);
    if (data.length < 32) return Buffer.concat([Buffer.from([0xa0 | data.length]), data]);
    if (data.length < 256) return Buffer.concat([Buffer.from([0xd9, data.length]), data]);
  }
  if (Number.isSafeInteger(value) && value >= 0 && value <= 0xffffffff) {
    if (value < 128) return Buffer.from([value]);
    const encoded = Buffer.alloc(5);
    encoded[0] = 0xce;
    encoded.writeUInt32BE(value, 1);
    return encoded;
  }
  if (Array.isArray(value) && value.length < 16) {
    return Buffer.concat([Buffer.from([0x90 | value.length]), ...value.map(encodeProjection)]);
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const fields = Object.entries(value);
    if (fields.length < 16) {
      return Buffer.concat([Buffer.from([0x80 | fields.length]), ...fields.flat().map(encodeProjection)]);
    }
  }
  throw new TypeError(`unsupported directory projection value: ${JSON.stringify(value)}`);
}

function seedBusinessState(dbPath, { peer, other, grant, entry, port }) {
  withDatabase(dbPath, {}, (db) => {
    db.exec("BEGIN IMMEDIATE");
    // Consume every existing invite so a pending invite cannot be resurrected.
    const consumed = db.prepare("UPDATE invites SET state = 'consumed', applicant = ?, operation_id = 'op-consumed'").run(peer);
    if (consumed.changes === 0) {
      db.prepare("INSERT INTO invites (nonce_hash, mode, expires_at, state, applicant, operation_id) VALUES ('fixture-nonce', 'mutual', 9999999999, 'consumed', ?, 'op-consumed')").run(peer);
    }
    // Bind the outbound relation to the projection grant and preserve the revoked inbound epoch.
    db.prepare("INSERT OR REPLACE INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?, 'outbound', 'active', 2, ?, 'op-active')").run(peer, grant);
    db.prepare("INSERT OR REPLACE INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?, 'inbound', 'revoked', 4, ?, 'op-revoked')").run(other, "22".repeat(32));
    db.prepare("INSERT OR REPLACE INTO peers (node_id, key, name, addresses) VALUES (?, '', 'fixture-peer', '')").run(peer);
    db.prepare("INSERT OR REPLACE INTO remote_directory_watermarks (source_node_id, version, digest) VALUES (?, 7, ?)").run(peer, "a".repeat(64));
    const snapshot = encodeProjection({
      type: "directory.update",
      body: {
        node_id: peer,
        node_name: "fixture-peer",
        version: 7,
        grant_id: grant,
        entries: [{
          service: { entry_id: entry, name: "Fixed TCP", endpoint_type: "tcp_port", group_id: "remote", group_name: "Remote" },
          status: "unknown",
          last_updated: 1700000000,
        }],
      },
    });
    db.prepare("INSERT OR REPLACE INTO remote_directory_projections (source_node_id, node_name, version, grant_id, snapshot) VALUES (?, 'fixture-peer', 7, ?, ?)").run(peer, grant, snapshot);
    db.prepare("INSERT OR REPLACE INTO tcp_mappings (source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at) VALUES (?, ?, ?, ?, 'manual', 'active', NULL, 0)").run(peer, entry, grant, port);
    db.exec("COMMIT");
  });
}

function businessState(dbPath, { peer, other }) {
  return withDatabase(dbPath, { readOnly: true }, (db) => {
    const relation = db.prepare("SELECT state, epoch, grant_id FROM relations WHERE peer = ? AND direction = ?");
    const asValues = (row) => row ? Object.values(row) : null;
    return {
      local_aliases: db.prepare("SELECT node_id, alias FROM local_aliases ORDER BY node_id").all().map(Object.values),
      invites: db.prepare("SELECT nonce_hash, state, applicant, operation_id FROM invites ORDER BY nonce_hash").all().map(Object.values),
      revoked_relation: asValues(relation.get(other, "inbound")),
      active_relation: asValues(relation.get(peer, "outbound")),
      watermark: asValues(db.prepare("SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?").get(peer)),
      tcp_mappings: db.prepare("SELECT source_node_id, entry_id, grant_id, assigned_port, mode, state FROM tcp_mappings ORDER BY source_node_id, entry_id").all().map(Object.values),
    };
  });
}

module.exports = { withDatabase, readDatabaseHeader, dbSnapshot, readMarker, seedBusinessState, businessState };
