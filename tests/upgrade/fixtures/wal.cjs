"use strict";

// Hold committed WAL frames until the test has checked the upgrade result.
const fs = require("node:fs");
const { DatabaseSync } = require("node:sqlite");
const { createInterface } = require("node:readline");
const { setTimeout: delay } = require("node:timers/promises");

async function main() {
  const [dbPath, marker, readyPath] = process.argv.slice(2);
  const db = new DatabaseSync(dbPath);
  const input = createInterface({ input: process.stdin });
  try {
    if (db.prepare("PRAGMA journal_mode").get().journal_mode !== "wal") {
      throw new Error("the switched database is not in WAL mode");
    }
    db.exec("PRAGMA synchronous = FULL; PRAGMA wal_autocheckpoint = 0");
    const deadline = Date.now() + 30000;
    for (;;) {
      try {
        db.exec("BEGIN IMMEDIATE");
        break;
      } catch (error) {
        if (![5, 6].includes(error.errcode)) throw error;
        if (Date.now() > deadline) throw new Error("cannot acquire the write lock");
        await delay(200);
      }
    }
    db.prepare("INSERT INTO fixture_upgrade_marker (id, note) VALUES (999, ?)").run(marker);
    db.exec("COMMIT");
    fs.writeFileSync(readyPath, "", { mode: 0o600, flag: "wx" });
    process.stdout.write("wal-ready\n");
    const { value: command } = await input[Symbol.asyncIterator]().next();
    if (command?.trim() !== "close") throw new Error("the WAL writer was not released cleanly");
    const { count } = db.prepare("SELECT count(*) AS count FROM fixture_upgrade_marker WHERE id = 999").get();
    process.stdout.write(`marker-count ${count}\n`);
  } finally {
    input.close();
    db.close();
  }
}

main().catch((error) => {
  console.error(`writer: ${error.message}`);
  process.exitCode = 2;
});
