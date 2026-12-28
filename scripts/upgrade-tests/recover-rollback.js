"use strict";

// recover-rollback domain tests for the NexCab upgrade tool. Run through scripts/test-upgrade.js.

const { spawn } = require("node:child_process");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const {
  ENGINE,
  OPS,
  sha256,
  fileSha256,
  buildLinuxPackage,
  extractArchive,
  buildSuccessorPackage,
  freeGatewayPort,
  install,
  runUpgrade,
  setupScene,
  parseUpgradeJson,
  readLedger,
  waitFor,
  combinedOutput,
  runUpgradeTool,
  recoverArgs,
  sampleSceneState,
  spawnUpgradeChild,
  killProcessGroup,
  killWhenLedgerMatches,
  waitChildExit,
  programLayout,
  PY_JOURNAL_WRITER,
  readMarker,
  withScene,
  killHolder,
  stubDaemonHoldsLockPython,
  STUB_CLI_READY,
  makeTransientVerifyFixture,
  makeTransientPreflight,
  releaseStubLockHolder,
  cleanupVerifyRuntime,
  stopTestDaemonPid,
  spawnLedgerKillWatcher,
  prepareActiveServiceScene,
  spawnServiceUpgradeChild,
} = require("../upgrade-test-fixture.js");


// Regression for the review finding: a write that lives only in a database
// companion file (-wal/-shm/-journal) while the main database digest stays
// at the recorded baseline is evidence of possible writes, NOT proof of no
// writes. The evidence decision must keep the scene stopped (exit 4,
// needs-manual) instead of rolling back to the old database.
//
// Construction (test orchestration only; no production hook): the successor
// package B rejects the migrated v2 database fail-closed, so verification
// always fails. The test waits for the cutover commit point, then drives a
// python writer that opens an explicit write transaction on the live
// database and keeps it open: the pending marker row sits in the companion
// file while the main database file bytes remain identical to the recorded
// baseline. The production storage contract enforces rollback-journal mode
// (the preflight database-journal check, and the fixture driver normalizes
// to DELETE), so the companion surfaces as -journal; the evidence decision
// treats -wal/-shm/-journal identically, which is what this test pins down.
// After the tool exits, the test commits the pending write through the
// same writer and reads it back with an independent reader, proving the
// write was neither discarded nor rolled back.
test("verification failure with a companion-file-only write keeps the scene stopped (no rollback)", async () => {
  await withScene("journal-sidecar", "0.1.0", async (scene) => {
    const bArchive = buildSuccessorPackage(scene.work, "journal-sidecar", {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 2,
      plan: [{ version: 2, name: "fixture_upgrade_marker", sql: "CREATE TABLE fixture_upgrade_marker (id INTEGER PRIMARY KEY, note TEXT)" }],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    // Run the upgrade in the background so the test can interleave the write
    // during the verification window.
    // Pause only the test process after the verified switch is published.
    const hook = path.join(scene.work, "wait-for-writer.js");
    fs.writeFileSync(hook, `const fs = require("node:fs");
const unlink = fs.unlinkSync;
fs.unlinkSync = function (file) {
  const result = unlink(file);
  if (String(file).endsWith(".nexcab-upgrade-incomplete")) {
    const deadline = Date.now() + 15000;
    while (!fs.existsSync(process.env.TEST_JOURNAL) && Date.now() < deadline) {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  }
  return result;
};`);
    const upgrade = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hook}`, TEST_JOURNAL: `${scene.dbPath}-journal`,
    });
    let upgradeOut = "";
    upgrade.stdout.on("data", (chunk) => { upgradeOut += chunk; });
    upgrade.stderr.resume();
    let writer = null;
    try {
      // Wait for the cutover commit point: the live database is now the
      // migrated v2 copy and the verification window (readiness polling,
      // up to READY_TIMEOUT_MS) is open.
      await waitFor(
        () => {
          const ledger = readLedger(scene);
          return Boolean(ledger && ledger.steps && ledger.steps.switched && ledger.steps.switched.result_at);
        },
        240000,
        "the upgrade did not reach the cutover commit point in time",
      );
      const baseline = readLedger(scene).post_migration_db_sha256;
      assert.ok(baseline, "the no-write baseline digest is recorded in the ledger");

      // Open a write transaction on the live database and keep it open:
      // the pending write lives in the companion file, the main database
      // bytes stay at the baseline digest.
      const marker = `journal-marker-${process.pid}-${Date.now()}`;
      writer = spawn("python3", ["-c", PY_JOURNAL_WRITER, scene.dbPath, marker], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let writerOut = "";
      writer.stdout.on("data", (chunk) => { writerOut += chunk; });
      writer.stderr.resume();
      await waitFor(() => writerOut.includes("txn-open"), 60000, "the test writer did not open its write transaction");

      // Pin down the regression premise: a companion file is present AND
      // the main database digest is unchanged (exactly the state the old
      // evidence check misread as "no new writes").
      assert.ok(
        fs.existsSync(`${scene.dbPath}-journal`) || fs.existsSync(`${scene.dbPath}-wal`),
        "the write transaction left a database companion file",
      );
      assert.equal(
        fileSha256(scene.dbPath),
        baseline,
        "the main database digest stayed at the baseline while the write was pending in the companion file",
      );

      // The upgrade must now fail verification and keep the scene stopped.
      const { code: exitCode } = await waitChildExit(upgrade, 60000);
      assert.equal(exitCode, ENGINE.EXIT_MANUAL, `companion-file-only write exit ${exitCode}: ${upgradeOut}`);
      const report = parseUpgradeJson(upgradeOut);
      assert.equal(report && report.exit_class, ENGINE.EXIT_MANUAL);
      assert.match(report.message || "", /companion file/i, "the failure names the companion-file evidence");

      const ledger = readLedger(scene);
      assert.equal(ledger && ledger.phase, "needs-manual", "the ledger marks the operation needs-manual, not rolled-back");
      assert.ok(ledger.failure && ledger.failure.manual_path, "the manual recovery path is recorded");

      // No rollback: the live database is still the migrated v2 database
      // (a rollback would have restored A's v1 database), the program is
      // still B, the backup is kept and nothing runs against the home.
      assert.equal(ENGINE.dbInfo(scene.dbPath).user_version, 2, "the live database was not rolled back to the old schema");
      const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
      assert.match(installRecord, /NEXCAB_VERSION='0\.2\.0'/, "the program was not rolled back");
      assert.equal(fs.readdirSync(path.join(scene.prefix, "backups")).length, 1, "the backup is kept");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "the instance stays stopped");

      // The pending write was not discarded: commit it through the same
      // writer and read it back with an independent reader.
      writer.stdin.write("commit\n");
      writer.stdin.end();
      const writerExit = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`the writer did not finish in time: ${writerOut}`)), 60000);
        writer.once("exit", (code) => {
          clearTimeout(timer);
          resolve(code);
        });
      });
      assert.equal(writerExit, 0, `the writer failed: ${writerOut}`);
      assert.match(writerOut, /marker-count 1\b/, "the pending marker row survived the verification failure");
      assert.equal(readMarker(scene.dbPath), marker, "an independent reader sees the preserved write");
      writer = null;
    } finally {
      if (writer) writer.kill("SIGKILL");
      if (upgrade.exitCode === null) killProcessGroup(upgrade);
    }
  });
});


test("post-verification unconfirmed stop records needs-manual with the manual recovery path (no rollback)", async () => {
  const port = await freeGatewayPort();
  const f = makeTransientVerifyFixture("transient-stop-unconfirmed", {
    daemonScript: stubDaemonHoldsLockPython(port),
    cliScript: STUB_CLI_READY,
    gateway: `127.0.0.1:${port}`,
  });
  let thrown = null;
  const startedAt = Date.now();
  try {
    OPS.__test.verifyUpgrade(f.ctx, f.ledger, makeTransientPreflight());
  } catch (error) {
    thrown = error;
  } finally {
    releaseStubLockHolder(f.dir);
    cleanupVerifyRuntime(f.ledger);
  }
  const elapsed = Date.now() - startedAt;
  assert.ok(thrown instanceof ENGINE.UpgradeError, `verifyUpgrade must fail, got: ${thrown}`);
  assert.equal(
    thrown.exitClass,
    ENGINE.EXIT_MANUAL,
    `post-verification unconfirmed stop must exit 4, got ${thrown.exitClass}: ${thrown.message}`,
  );
  assert.equal(ENGINE.EXIT_MANUAL, 4, "EXIT_MANUAL is exit code 4");
  // The stop detail proves the daemon process is observably exited while the
  // lock is still held: exactly the state that must never be misread as a
  // confirmed stop.
  assert.match(thrown.message, /did not stop cleanly/);
  assert.match(thrown.message, /process exited: yes/);
  assert.match(thrown.message, /instance lock: held/);
  assert.match(thrown.message, /stop unconfirmed|remains running|not confirmed/i);
  assert.doesNotMatch(thrown.message, /kept stopped|service is confirmed stopped/i);
  // The ledger carries the manual recovery state in memory AND on disk
  // before the throw: --status and --recover locate it from the saved
  // record (failure { at, step, reason, manual_path }).
  assert.equal(f.ledger.phase, "needs-manual");
  assert.ok(f.ledger.failure && f.ledger.failure.at, "the failure timestamp is recorded");
  assert.equal(f.ledger.failure.step, "verified");
  assert.match(f.ledger.failure.reason, /did not stop cleanly/);
  assert.ok(
    f.ledger.failure.manual_path && f.ledger.failure.manual_path.includes(f.backupDir),
    "the manual recovery path names the backup directory",
  );
  assert.match(f.ledger.failure.manual_path, /--restore-backup/);
  const saved = JSON.parse(fs.readFileSync(f.ctx.stateFile, "utf8"));
  assert.equal(saved.phase, "needs-manual", "the saved ledger marks the operation needs-manual");
  assert.equal(saved.failure && saved.failure.step, "verified");
  assert.ok(saved.failure && saved.failure.manual_path, "the saved ledger records the manual recovery path");
  // No rollback under an unconfirmed stop: the live database is untouched
  // (still at the baseline), the staged old database was NOT restored, and
  // the backup is kept.
  assert.equal(fileSha256(f.dbPath), f.liveDigest, "the live database was not rolled back");
  assert.ok(fs.existsSync(f.oldDbPath), "the staged old database was not restored (no rollback happened)");
  assert.ok(fs.existsSync(f.backupDir), "the backup is kept");
  // The stop escalation (TERM ignored -> KILL) stayed within its bounded
  // budget; it did not hang.
  assert.ok(elapsed < 40000, `the bounded stop wait must stay bounded, took ${elapsed}ms`);
});


test("pre-switch crash recovery completes once and preserves old/staging/backup artifacts", async () => {
  await withScene("recover-preswitch", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const hookPath = path.join(scene.work, "kill-before-prepare-intent.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalRename = fs.renameSync.bind(fs);
fs.renameSync = function (source, destination, ...rest) {
  const result = originalRename(source, destination, ...rest);
  if (String(destination) === process.env.WATCH_STATE) {
    try {
      const ledger = JSON.parse(fs.readFileSync(destination, "utf8"));
      const steps = (ledger && ledger.steps) || {};
      if (
        ledger.phase === "in-progress" &&
        steps["backed-up"] && steps["backed-up"].result_at &&
        !steps.prepared &&
        !(steps.switched && steps.switched.intent_at)
      ) {
        process.kill(process.pid, "SIGKILL");
      }
    } catch {}
  }
  return result;
};
`,
      { mode: 0o600 },
    );
    const child = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hookPath}`,
      WATCH_STATE: stateFile,
    });
    child.stdout.resume();
    child.stderr.resume();
    try {
      const killed = await waitChildExit(child, 60000);
      assert.equal(killed.signal, "SIGKILL", `upgrade was not force-killed before prepare (code=${killed.code}, signal=${killed.signal})`);
      const killedLedger = readLedger(scene);
      assert.equal(killedLedger.phase, "in-progress");
      assert.ok(!(killedLedger.steps.prepared && killedLedger.steps.prepared.intent_at), "prepared intent not recorded before the kill");
      assert.ok(!(killedLedger.steps.switched && killedLedger.steps.switched.intent_at), "switched intent not recorded before the kill");
    } finally {
      killProcessGroup(child);
    }
    const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(first.status, ENGINE.EXIT_OK, `pre-switch recover failed: ${combinedOutput(first)}`);
    const completed = readLedger(scene);
    assert.equal(completed.phase, "completed");
    assert.ok(completed.backup_dir && fs.existsSync(completed.backup_dir), "backup preserved");
    assert.ok(completed.artifacts.old_program && fs.existsSync(completed.artifacts.old_program), "old program preserved for explicit cleanup");
    assert.ok(completed.artifacts.db_stage && fs.existsSync(completed.artifacts.db_stage), "staging preserved for explicit cleanup");
    assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "instance stopped");
    const afterFirst = sampleSceneState(scene);
    const ledgerBytes = fs.readFileSync(stateFile, "utf8");
    const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(second.status, ENGINE.EXIT_OK, `completed re-entry failed: ${combinedOutput(second)}`);
    assert.equal(fs.readFileSync(stateFile, "utf8"), ledgerBytes, "completed re-entry does not rewrite ledger");
    assert.deepEqual(sampleSceneState(scene), afterFirst, "completed re-entry does not change state");
  });
});


test("recover at switched/post-switch intent goes manual without completion, verification, rollback or cleanup", async () => {
  await withScene("recover-postswitch-manual", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const child = spawnUpgradeChild(bExtract, bArchive, scene);
    child.stdout.resume();
    child.stderr.resume();
    try {
      await killWhenLedgerMatches(
        child,
        scene,
        (ledger) => Boolean(ledger && ledger.steps && ledger.steps.switched && ledger.steps.switched.result_at && !(ledger.steps.verified && ledger.steps.verified.result_at)),
        180000,
        "post-switch kill condition",
      );
      const killed = await waitChildExit(child, 30000);
      assert.equal(killed.signal, "SIGKILL", "upgrade was not force-killed after switched");
    } finally {
      killProcessGroup(child);
    }
    const beforeRecover = sampleSceneState(scene);
    const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(first.status, ENGINE.EXIT_MANUAL, `post-switch recover must exit 4: ${combinedOutput(first)}`);
    assert.match(combinedOutput(first), /interrupted during or after the switch|manual recovery/i);
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "needs-manual");
    assert.ok(!ledger.steps.verified || !ledger.steps.verified.result_at, "recover must not auto-verify after switched");
    assert.ok(fs.existsSync(ledger.backup_dir), "backup preserved");
    assert.ok(ledger.artifacts.old_program && fs.existsSync(ledger.artifacts.old_program), "old program preserved (no rollback/cleanup)");
    assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "instance stopped");
    const afterFirst = sampleSceneState(scene);
    const ledgerBytes = fs.readFileSync(stateFile, "utf8");
    const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(second.status, ENGINE.EXIT_MANUAL, `manual re-entry must stay exit 4: ${combinedOutput(second)}`);
    assert.equal(fs.readFileSync(stateFile, "utf8"), ledgerBytes, "needs-manual re-entry does not rewrite ledger");
    assert.deepEqual(sampleSceneState(scene), afterFirst, "manual re-entry does not change state");
    assert.equal(afterFirst.db, beforeRecover.db, "switched database is preserved");
    assert.equal(afterFirst.program, beforeRecover.program, "switched program is preserved");
    const third = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(third.status, ENGINE.EXIT_MANUAL, "repeated manual re-entry stays manual");
    assert.equal(fs.readFileSync(stateFile, "utf8"), ledgerBytes, "repeated manual re-entry is read-only");
  });
});


test("recover completes a verified ledger read-only and tampered verified targets go manual", async () => {
  await withScene("recover-verified-readonly", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const completedBytes = fs.readFileSync(stateFile, "utf8");
    const completed = JSON.parse(completedBytes);
    const stateBefore = sampleSceneState(scene);

    // Terminal completed re-entry is strictly read-only: no cleanup, no
    // file/service change, ledger bytes unchanged.
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(recover.status, ENGINE.EXIT_OK, `completed re-entry ${attempt}: ${combinedOutput(recover)}`);
      assert.equal(fs.readFileSync(stateFile, "utf8"), completedBytes, `completed re-entry ${attempt}: ledger unchanged`);
      assert.deepEqual(sampleSceneState(scene), stateBefore, `completed re-entry ${attempt}: state unchanged`);
    }

    // Reconstruct the verified-recorded / completed-unrecorded window from
    // the real ledger and tamper the installed config: read-only completion
    // must refuse and keep the scene manual without rewriting files.
    const tampered = JSON.parse(completedBytes);
    tampered.phase = "in-progress";
    delete tampered.completed_at;
    if (tampered.steps) delete tampered.steps.completed;
    fs.writeFileSync(stateFile, `${JSON.stringify(tampered, null, 2)}\n`, { mode: 0o600 });
    const configBytes = fs.readFileSync(scene.configPath);
    fs.appendFileSync(scene.configPath, "# tampered-after-verified\n");
    const tamperedBytes = fs.readFileSync(scene.configPath);
    const refused = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(refused.status, ENGINE.EXIT_MANUAL, `tampered verified target must exit 4: ${combinedOutput(refused)}`);
    assert.match(combinedOutput(refused), /read-only|does not match|manual/i);
    assert.equal(readLedger(scene).phase, "needs-manual");
    assert.equal(fs.readFileSync(scene.configPath).equals(tamperedBytes), true, "tampered config is untouched by the refusal");

    // Restore config and the verified-in-progress ledger window: read-only
    // verification records completed without touching any file.
    fs.writeFileSync(scene.configPath, configBytes, { mode: 0o600 });
    const repairedLedger = JSON.parse(completedBytes);
    repairedLedger.phase = "in-progress";
    delete repairedLedger.completed_at;
    if (repairedLedger.steps) delete repairedLedger.steps.completed;
    fs.writeFileSync(stateFile, `${JSON.stringify(repairedLedger, null, 2)}\n`, { mode: 0o600 });
    const beforeRepair = sampleSceneState(scene);
    const repaired = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(repaired.status, ENGINE.EXIT_OK, `read-only verified completion failed: ${combinedOutput(repaired)}`);
    const after = readLedger(scene);
    assert.equal(after.phase, "completed");
    assert.deepEqual(sampleSceneState(scene), beforeRepair, "read-only verified completion changed no file");
  });
});


test("interrupted backup and missing metadata are preserved and refused, never rebuilt or resampled", async () => {
  // 1. Kill during backup copy (directory exists, metadata missing) and
  // recover: the backup step intent/directory means manual, no deletion or
  // rebuild and no baseline resampling.
  {
    const scene = await setupScene("recover-backup-interrupted", "0.1.0");
    let child = null;
    try {
      const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
      const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
      child = spawnUpgradeChild(bExtract, bArchive, scene);
      child.stdout.resume();
      child.stderr.resume();
      const backupRoot = path.join(scene.prefix, "backups");
      await killWhenLedgerMatches(
        child,
        scene,
        (ledger) => {
          if (!fs.existsSync(backupRoot)) return false;
          const dirs = fs.readdirSync(backupRoot).filter((name) => name.startsWith("nexcab-"));
          return dirs.length > 0 && !fs.existsSync(path.join(backupRoot, dirs[0], "metadata.json"));
        },
        180000,
        "backup interruption kill condition",
      );
      const killed = await waitChildExit(child, 30000);
      assert.equal(killed.signal, "SIGKILL");
      child = null;
      const dirs = fs.readdirSync(backupRoot).filter((name) => name.startsWith("nexcab-"));
      assert.equal(dirs.length, 1, "one incomplete backup directory exists");
      const partialDir = path.join(backupRoot, dirs[0]);
      fs.writeFileSync(path.join(partialDir, "partial-garbage"), "partial");
      const before = sampleSceneState(scene);
      const marker = fileSha256(path.join(partialDir, "partial-garbage"));
      const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(first.status, ENGINE.EXIT_MANUAL, `interrupted backup recover must exit 4: ${combinedOutput(first)}`);
      assert.match(combinedOutput(first), /backup step was interrupted|backup.*exists|manual recovery/i);
      const ledger = readLedger(scene);
      assert.equal(ledger.phase, "needs-manual");
      assert.ok(fs.existsSync(partialDir), "incomplete backup directory preserved");
      assert.ok(fs.existsSync(path.join(partialDir, "partial-garbage")), "partial content preserved");
      assert.equal(fileSha256(path.join(partialDir, "partial-garbage")), marker, "partial content unchanged");
      assert.ok(!fs.existsSync(path.join(partialDir, "metadata.json")), "metadata is not fabricated");
      assert.equal(fileSha256(scene.dbPath), before.db, "live database not modified or resampled");
      const ledgerBytes = fs.readFileSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), "utf8");
      const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(second.status, ENGINE.EXIT_MANUAL, `second recover stays manual: ${combinedOutput(second)}`);
      assert.equal(fs.readFileSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), "utf8"), ledgerBytes, "manual re-entry does not rewrite ledger");
    } finally {
      killProcessGroup(child);
      fs.rmSync(scene.work, { recursive: true, force: true });
    }
  }

  // 2. A completed backup's metadata is deleted after the backed-up result
  // was recorded: recovery must refuse and preserve the directory unchanged.
  {
    const scene = await setupScene("recover-backup-metadata-missing", "0.1.0");
    let child = null;
    try {
      const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
      const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
      child = spawnUpgradeChild(bExtract, bArchive, scene);
      child.stdout.resume();
      child.stderr.resume();
      await killWhenLedgerMatches(
        child,
        scene,
        (ledger) => Boolean(ledger && ledger.steps && ledger.steps["backed-up"] && ledger.steps["backed-up"].result_at && !(ledger.steps.prepared && ledger.steps.prepared.result_at)),
        180000,
        "backed-up kill condition",
      );
      const killed = await waitChildExit(child, 30000);
      assert.equal(killed.signal, "SIGKILL");
      child = null;
      const ledger = readLedger(scene);
      const backupDir = ledger.backup_dir;
      fs.rmSync(path.join(backupDir, "metadata.json"));
      const marker = path.join(backupDir, "preserve-marker");
      fs.writeFileSync(marker, "preserved\n");
      const backupBefore = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));
      const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(first.status, ENGINE.EXIT_MANUAL, `missing metadata recover must exit 4: ${combinedOutput(first)}`);
      assert.match(combinedOutput(first), /backup evidence is missing|cannot be read|failed verification|manual recovery/i);
      assert.equal(readLedger(scene).phase, "needs-manual");
      assert.ok(fs.existsSync(marker), "backup directory preserved");
      assert.ok(!fs.existsSync(path.join(backupDir, "metadata.json")), "metadata not fabricated");
      assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupBefore, "backup db unchanged");
    } finally {
      killProcessGroup(child);
      fs.rmSync(scene.work, { recursive: true, force: true });
    }
  }
});


test("active-service verified recovery completes read-only without stopping the running service", async () => {
  await withScene("service-verified-recovery", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const active = await prepareActiveServiceScene(scene, "verified");
    let child = null;
    let watcher = null;
    try {
      const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
      child = spawnServiceUpgradeChild(bExtract, bArchive, scene, true, active.runtimeDir, active.stub);
      let output = "";
      child.stdout.on("data", (chunk) => { output += chunk.toString(); });
      child.stderr.on("data", (chunk) => { output += chunk.toString(); });
      watcher = spawnLedgerKillWatcher(
        child.pid,
        stateFile,
        "const s = ledger.steps || {}; return Boolean(s.verified && s.verified.result_at && ledger.phase !== 'completed' && !(s.completed && s.completed.result_at));",
        180000,
      );
      const killed = await waitChildExit(child, 190000);
      killHolder(watcher);
      watcher = null;
      assert.equal(killed.signal, "SIGKILL", `not killed after verified: ${output.slice(-500)}`);
      killProcessGroup(child);
      child = null;
      const killedLedger = readLedger(scene);
      assert.ok(killedLedger.steps.verified && killedLedger.steps.verified.result_at, "verified recorded");
      assert.notEqual(killedLedger.phase, "completed", "completed not recorded");
      const servicePid = active.stub.readPid();
      assert.ok(servicePid, "verified managed service running");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "held", "service holds lock");
      const logBeforeRecover = active.stub.readLog();
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene, {
        PATH: `${active.stub.binDir}:${process.env.PATH}`,
        XDG_RUNTIME_DIR: active.runtimeDir,
      });
      assert.equal(recover.status, ENGINE.EXIT_OK, `recovery read-only completion failed: ${combinedOutput(recover)}`);
      const completed = readLedger(scene);
      assert.equal(completed.phase, "completed");
      assert.equal(active.stub.readPid(), servicePid, "running service untouched");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "held", "service still holds lock");
      assert.equal(
        (active.stub.readLog().match(/stop nexcab\.service/g) || []).length,
        (logBeforeRecover.match(/stop nexcab\.service/g) || []).length,
        "read-only completion must not stop the service",
      );
      const layout = programLayout(scene);
      assert.ok(layout.oldDirs.length >= 1, "old program copy preserved (no cleanup)");
      assert.ok(fs.existsSync(completed.backup_dir), "backup preserved");
      const ledgerBytes = fs.readFileSync(stateFile, "utf8");
      const stateBefore = sampleSceneState(scene);
      const second = runUpgradeTool(bExtract, recoverArgs(scene), scene, {
        PATH: `${active.stub.binDir}:${process.env.PATH}`,
        XDG_RUNTIME_DIR: active.runtimeDir,
      });
      assert.equal(second.status, ENGINE.EXIT_OK, `second recover no-op: ${combinedOutput(second)}`);
      assert.equal(fs.readFileSync(stateFile, "utf8"), ledgerBytes, "ledger unchanged");
      assert.equal(active.stub.readPid(), servicePid, "service still running");
      assert.deepEqual(sampleSceneState(scene), stateBefore, "state unchanged");
    } finally {
      killHolder(watcher);
      killProcessGroup(child);
      await active.stub.stopDaemon().catch(() => {});
      stopTestDaemonPid(active.daemon.pid);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "lock did not free").catch(() => {});
    }
  });
});


test("active-service verified recovery refuses an untrusted lock holder as manual", async () => {
  await withScene("service-verified-foreign", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const active = await prepareActiveServiceScene(scene, "verified-foreign");
    let child = null;
    let watcher = null;
    try {
      const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
      child = spawnServiceUpgradeChild(bExtract, bArchive, scene, true, active.runtimeDir, active.stub);
      child.stdout.resume();
      child.stderr.resume();
      watcher = spawnLedgerKillWatcher(
        child.pid,
        stateFile,
        "const s = ledger.steps || {}; return Boolean(s.verified && s.verified.result_at && ledger.phase !== 'completed' && !(s.completed && s.completed.result_at));",
        180000,
      );
      const killed = await waitChildExit(child, 190000);
      killHolder(watcher);
      watcher = null;
      assert.equal(killed.signal, "SIGKILL", "not killed after verified");
      killProcessGroup(child);
      child = null;
      assert.ok(active.stub.readPid(), "verified service running");
      fs.writeFileSync(
        active.unitPath,
        '[Service]\nExecStart="/tmp/elsewhere/bin/nexcabd" --home "/tmp/elsewhere"\n',
        { mode: 0o644 },
      );
      const pidBefore = active.stub.readPid();
      const logBefore = active.stub.readLog();
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene, {
        PATH: `${active.stub.binDir}:${process.env.PATH}`,
        XDG_RUNTIME_DIR: active.runtimeDir,
      });
      assert.equal(recover.status, ENGINE.EXIT_MANUAL, `foreign unit lock holder must go manual: ${combinedOutput(recover)}`);
      assert.match(combinedOutput(recover), /cannot be attributed|verified managed service|manual recovery/i);
      assert.equal(readLedger(scene).phase, "needs-manual", "manual refusal recorded");
      assert.equal(active.stub.readPid(), pidBefore, "refusal must not stop the running service");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "held", "service still holds lock");
      assert.equal(
        (active.stub.readLog().match(/stop nexcab\.service/g) || []).length,
        (logBefore.match(/stop nexcab\.service/g) || []).length,
        "manual refusal must not call systemctl stop",
      );
    } finally {
      killHolder(watcher);
      killProcessGroup(child);
      await active.stub.stopDaemon().catch(() => {});
      stopTestDaemonPid(active.daemon.pid);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "lock did not free").catch(() => {});
    }
  });
});

test("terminal recover and status re-entry perform no file writes and create no lock files", async () => {
  await withScene("recover-terminal-readonly", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const stateDir = path.join(scene.prefix, "lib", "nexcab-upgrade-state");
    const stateFile = path.join(stateDir, ".upgrade-state.json");
    const lockPath = path.join(stateDir, ".upgrade-lock");
    const snapshotDir = () => {
      const entries = {};
      for (const name of fs.readdirSync(stateDir).sort()) {
        const full = path.join(stateDir, name);
        const stats = fs.statSync(full);
        entries[name] = stats.isFile() ? fileSha256(full) : "dir";
      }
      return entries;
    };

    // Terminal re-entry must not recreate a missing lock or rewrite the ledger.
    fs.rmSync(lockPath, { force: true });
    const completedBytes = fs.readFileSync(stateFile);
    const completedDir = snapshotDir();
    const completedRecover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(completedRecover.status, ENGINE.EXIT_OK, `completed recover: ${combinedOutput(completedRecover)}`);
    assert.equal(fs.readFileSync(stateFile).equals(completedBytes), true, "completed ledger unchanged");
    assert.deepEqual(snapshotDir(), completedDir, "completed recover created/modified no state files");
    assert.ok(!fs.existsSync(lockPath), "completed recover did not create the upgrade lock file");
    const completedStatus = runUpgradeTool(bExtract, ["--status", "--prefix", scene.prefix, "--home", scene.home, "--json"], scene);
    assert.equal(completedStatus.status, ENGINE.EXIT_OK, `completed status: ${combinedOutput(completedStatus)}`);
    assert.deepEqual(snapshotDir(), completedDir, "completed status created/modified no state files");
    assert.ok(!fs.existsSync(lockPath), "completed status did not create the upgrade lock file");

    // needs-manual terminal re-entry/status: read-only, no lock file created.
    const manualLedger = JSON.parse(completedBytes.toString("utf8"));
    manualLedger.phase = "needs-manual";
    manualLedger.failure = {
      at: new Date().toISOString(),
      step: "verified",
      reason: "fixture manual",
      manual_path: "fixture manual path",
    };
    const manualBytes = Buffer.from(`${JSON.stringify(manualLedger, null, 2)}\n`);
    fs.writeFileSync(stateFile, manualBytes, { mode: 0o600 });
    fs.rmSync(lockPath, { force: true });
    const manualDir = snapshotDir();
    const manualRecover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(manualRecover.status, ENGINE.EXIT_MANUAL, `needs-manual recover: ${combinedOutput(manualRecover)}`);
    assert.equal(fs.readFileSync(stateFile).equals(manualBytes), true, "needs-manual ledger unchanged");
    assert.deepEqual(snapshotDir(), manualDir, "needs-manual recover created/modified no state files");
    assert.ok(!fs.existsSync(lockPath), "needs-manual recover did not create the upgrade lock file");
    const manualStatus = runUpgradeTool(bExtract, ["--status", "--prefix", scene.prefix, "--home", scene.home, "--json"], scene);
    assert.equal(manualStatus.status, ENGINE.EXIT_MANUAL, `needs-manual status: ${combinedOutput(manualStatus)}`);
    assert.deepEqual(snapshotDir(), manualDir, "needs-manual status created/modified no state files");
    assert.ok(!fs.existsSync(lockPath), "needs-manual status did not create the upgrade lock file");
  });
});
