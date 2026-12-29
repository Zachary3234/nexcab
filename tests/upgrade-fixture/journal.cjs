"use strict";

// Keep the live write pending while the test checks the database companion file.
const { DatabaseSync } = require("node:sqlite");
const { createInterface } = require("node:readline");
const { setTimeout: delay } = require("node:timers/promises");

async function main() {
  const [dbPath, marker] = process.argv.slice(2);
  const db = new DatabaseSync(dbPath);
  const input = createInterface({ input: process.stdin });
  try {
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
    process.stdout.write("txn-open\n");
    const { value: command } = await input[Symbol.asyncIterator]().next();
    db.exec(command?.trim() === "commit" ? "COMMIT" : "ROLLBACK");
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
