"use strict";

// recover-rollback domain tests for the NexCab upgrade tool. Run through tests/upgrade/test-upgrade.js.

const { spawn } = require("node:child_process");
const assert = require("node:assert");
const { once } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");
const { test } = require("node:test");

const {
  ENGINE,
  WORKSPACE_VERSION,
  callNative,
  fileSha256,
  buildLinuxPackage,
  extractArchive,
  buildSuccessorPackage,
  freeLoopbackPort,
  runInstalledCli,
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
  spawnNative,
  killProcessGroup,
  waitChildExit,
  programLayout,
  WAL_WRITER,
  readMarker,
  withScene,
  stubVerificationDaemon,
  STUB_CLI_READY,
  makeTransientVerifyFixture,
  makeTransientPreflight,
  releaseStubLockHolder,
  cleanupVerifyRuntime,
  stopTestDaemonPid,
  prepareActiveServiceScene,
  spawnServiceUpgradeChild,
} = require("../fixtures/scene.cjs");

async function expectInterruption(child, point, timeoutMs = 60000) {
  let stderr = "";
  child.stdout.resume();
  child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
  try {
    const killed = await waitChildExit(child, timeoutMs);
    assert.equal(killed.signal, "SIGKILL", `upgrade did not stop at ${point}: ${stderr}`);
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      killProcessGroup(child);
      await waitChildExit(child, 5000);
    }
  }
}

function interruptUpgrade(extract, archive, scene, point) {
  const child = spawnUpgradeChild(extract, archive, scene, { NEXCAB_FIXTURE_POINT: point });
  return expectInterruption(child, point);
}

// A committed WAL write can leave the main file digest at the cutover
// baseline. Keep the writer open with automatic checkpointing disabled until
// verification has refused the companions and preserved the committed frames.
test("verification refuses a committed WAL write and preserves the switched database", async () => {
  await withScene("wal-sidecar", "0.1.0", async (scene) => {
    const bArchive = buildSuccessorPackage(scene.work, "wal-sidecar", {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 2,
      plan: [{ version: 2, name: "fixture_upgrade_marker", sql: "CREATE TABLE fixture_upgrade_marker (id INTEGER PRIMARY KEY, note TEXT)" }],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    // Run the upgrade in the background so the test can interleave the write
    // during the verification window.
    // Synchronize after the switch commits and its guard is removed.
    const writerReady = path.join(scene.work, "wal-writer-ready");
    const upgrade = spawnUpgradeChild(bExtract, bArchive, scene, {
      NEXCAB_FIXTURE_POINT: "guard-removed",
      TEST_JOURNAL: writerReady,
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

      const marker = `wal-marker-${process.pid}-${Date.now()}`;
      writer = spawn(process.execPath, [WAL_WRITER, scene.dbPath, marker, writerReady], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let writerOut = "";
      writer.stdout.on("data", (chunk) => { writerOut += chunk; });
      writer.stderr.resume();
      await waitFor(() => writerOut.includes("wal-ready"), 60000, "the test writer did not commit to the WAL");

      const wal = `${scene.dbPath}-wal`;
      assert.ok(fs.statSync(wal).size > 32, "the WAL contains committed frames");
      assert.ok(fs.existsSync(`${scene.dbPath}-shm`), "the WAL index is present");
      const walDigest = fileSha256(wal);
      assert.equal(
        fileSha256(scene.dbPath),
        baseline,
        "the committed write has not checkpointed to the main database",
      );

      // The upgrade must now fail verification and keep the scene stopped.
      const { code: exitCode } = await waitChildExit(upgrade, 60000);
      assert.equal(exitCode, ENGINE.EXIT_MANUAL, `companion-file-only write exit ${exitCode}: ${upgradeOut}`);
      const report = parseUpgradeJson(upgradeOut);
      assert.equal(report && report.exit_class, ENGINE.EXIT_MANUAL);
      assert.match(report.message || "", /companion file/i, "the failure names the companion-file evidence");
      assert.equal(fileSha256(wal), walDigest, "verification preserved the committed WAL frames");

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

      // Close the last SQLite writer normally, then inspect its checkpoint.
      writer.stdin.write("close\n");
      writer.stdin.end();
      const writerExit = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`the writer did not finish in time: ${writerOut}`)), 60000);
        writer.once("exit", (code) => {
          clearTimeout(timer);
          resolve(code);
        });
      });
      assert.equal(writerExit, 0, `the writer failed: ${writerOut}`);
      assert.match(writerOut, /marker-count 1\b/, "the committed marker row survived the verification failure");
      assert.equal(readMarker(scene.dbPath), marker, "an independent reader sees the preserved write");
      writer = null;
    } finally {
      if (writer) writer.kill("SIGKILL");
      if (upgrade.exitCode === null) killProcessGroup(upgrade);
    }
  });
});


test("verification save errors use only results and hashes actually published to the ledger", async () => {
  for (const when of ["before", "after"]) {
    await withScene("verify-save-" + when, WORKSPACE_VERSION, async (scene) => {
      const archive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
      const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
      const point = "verified-" + when + "-publish";
      const result = runUpgrade(extract, archive, scene, [], { NEXCAB_FIXTURE_POINT: point });
      assert.equal(result.status, ENGINE.EXIT_MANUAL, combinedOutput(result));
      const ledger = readLedger(scene);
      assert.equal(ledger.phase, "needs-manual");
      assert.equal(ledger.failure.step, "verified");
      assert.ok(ledger.failure.reason.includes(point));
      assert.ok(ledger.steps.verified.intent_at);
      assert.ok(!ledger.steps.completed && fs.existsSync(ledger.backup_dir));
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free");
      if (when === "before") {
        assert.ok(!ledger.steps.verified.result_at && !ledger.steps.verified.outcome);
        assert.ok(!ledger.post_verified_db_sha256);
      } else {
        assert.ok(ledger.steps.verified.result_at);
        assert.equal(ledger.steps.verified.outcome, "ok");
        assert.equal(ledger.post_verified_db_sha256, fileSha256(scene.dbPath));
      }
      const before = sampleSceneState(scene);
      const recovery = runUpgradeTool(extract, recoverArgs(scene), scene);
      assert.equal(recovery.status, ENGINE.EXIT_MANUAL, combinedOutput(recovery));
      assert.deepEqual(readLedger(scene), ledger);
      assert.deepEqual(sampleSceneState(scene), before);
    });
  }
});

test("a transient daemon leaving a journal on a clean stop cannot verify the database", async () => {
  const port = await freeLoopbackPort();
  const f = await makeTransientVerifyFixture("verify-stop-journal", {
    daemonScript: stubVerificationDaemon(port, false, true),
    cliScript: STUB_CLI_READY.replace("  status)", `  status)
    bash -c ': </dev/tcp/127.0.0.1/${port}' 2>/dev/null || exit 1`),
    gateway: `127.0.0.1:${port}`,
  });
  assert.throws(() => callNative({
    op: "service-verify", ctx: f.ctx, ledger: f.ledger, preflight: makeTransientPreflight(f),
  }), (error) => error.exitClass === 4 && /post-verification database.*companion/.test(error.message));
  const saved = JSON.parse(fs.readFileSync(f.ctx.stateFile, "utf8"));
  cleanupVerifyRuntime(saved);
  assert.equal(saved.phase, "needs-manual");
  assert.ok(!saved.post_verified_db_sha256 && !saved.steps.verified?.result_at);
  assert.equal(fileSha256(f.dbPath), f.liveDigest);
  assert.equal(fs.readFileSync(f.dbPath + "-journal", "utf8"), "pending journal");
});

test("post-verification unconfirmed stop records needs-manual with the manual recovery path (no rollback)", async () => {
  const port = await freeLoopbackPort();
  const f = await makeTransientVerifyFixture("transient-stop-unconfirmed", {
    daemonScript: stubVerificationDaemon(port, true),
    cliScript: STUB_CLI_READY.replace("  status)", `  status)
    bash -c ': </dev/tcp/127.0.0.1/${port}' 2>/dev/null || exit 1`),
    gateway: `127.0.0.1:${port}`,
  });
  let thrown = null;
  let saved;
  const startedAt = Date.now();
  try {
    callNative({ op: "service-verify", ctx: f.ctx, ledger: f.ledger, preflight: makeTransientPreflight(f) });
  } catch (error) {
    thrown = error;
  } finally {
    releaseStubLockHolder(f.dir);
    if (fs.existsSync(f.ctx.stateFile)) {
      saved = JSON.parse(fs.readFileSync(f.ctx.stateFile, "utf8"));
      cleanupVerifyRuntime(saved);
    }
  }
  const elapsed = Date.now() - startedAt;
  assert.ok(thrown instanceof Error, `native service verification must fail, got: ${thrown}`);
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
  // The worker persists the manual recovery evidence before returning error.
  assert.ok(saved, "verification wrote the ledger");
  assert.equal(saved.phase, "needs-manual");
  assert.ok(saved.failure && saved.failure.at, "the failure timestamp is recorded");
  assert.equal(saved.failure.step, "verified");
  assert.match(saved.failure.reason, /did not stop cleanly/);
  assert.ok(
    saved.failure.manual_path && saved.failure.manual_path.includes(f.backupDir),
    "the manual recovery path names the backup directory",
  );
  assert.match(saved.failure.manual_path, /--restore\s/);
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
  await withScene("recover-preswitch", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    await interruptUpgrade(bExtract, bArchive, scene, "backed-up");
    const killedLedger = readLedger(scene);
    assert.equal(killedLedger.phase, "in-progress");
    assert.ok(killedLedger.steps["backed-up"].result_at, "backup result recorded");
    assert.ok(!(killedLedger.steps.prepared && killedLedger.steps.prepared.intent_at), "prepared intent not recorded before the kill");
    assert.ok(!(killedLedger.steps.switched && killedLedger.steps.switched.intent_at), "switched intent not recorded before the kill");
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
    await interruptUpgrade(bExtract, bArchive, scene, "switched");
    const interrupted = readLedger(scene);
    assert.ok(interrupted.steps.switched.result_at, "switch result already recorded");
    assert.ok(!interrupted.steps.verified?.result_at, "verification result not recorded");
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
  await withScene("recover-verified-readonly", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const completedBytes = fs.readFileSync(stateFile, "utf8");
    const stateBefore = sampleSceneState(scene);

    // Terminal completed re-entry is strictly read-only: no cleanup, no
    // file/service change, ledger bytes unchanged.
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(recover.status, ENGINE.EXIT_OK, `completed re-entry ${attempt}: ${combinedOutput(recover)}`);
      assert.equal(fs.readFileSync(stateFile, "utf8"), completedBytes, `completed re-entry ${attempt}: ledger unchanged`);
      assert.deepEqual(sampleSceneState(scene), stateBefore, `completed re-entry ${attempt}: state unchanged`);
    }

    // Re-enter after verification was persisted but before completion.
    await interruptUpgrade(bExtract, bArchive, scene, "verified");
    const verified = readLedger(scene);
    assert.ok(verified.steps.verified.result_at && !verified.steps.completed, "verification recorded without completion");
    const verifiedBytes = fs.readFileSync(stateFile);
    const configBytes = fs.readFileSync(scene.configPath);
    fs.appendFileSync(scene.configPath, "# tampered-after-verified\n");
    const tamperedBytes = fs.readFileSync(scene.configPath);
    const refused = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(refused.status, ENGINE.EXIT_MANUAL, `tampered verified target must exit 4: ${combinedOutput(refused)}`);
    assert.match(combinedOutput(refused), /read-only|does not match|manual/i);
    assert.equal(readLedger(scene).phase, "needs-manual");
    assert.equal(fs.readFileSync(scene.configPath).equals(tamperedBytes), true, "tampered config is untouched by the refusal");

    // Restore the captured verified scene for the positive branch.
    fs.writeFileSync(scene.configPath, configBytes, { mode: 0o600 });
    fs.writeFileSync(stateFile, verifiedBytes, { mode: 0o600 });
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
    try {
      const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
      const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
      await interruptUpgrade(bExtract, bArchive, scene, "backup-created");
      const backupRoot = path.join(scene.prefix, "backups");
      const incomplete = readLedger(scene);
      assert.ok(incomplete.steps["backed-up"].intent_at && !incomplete.steps["backed-up"].result_at, "backup intent without a result");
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
      assert.equal(ledger.pre_cutover_db_sha256, incomplete.pre_cutover_db_sha256, "source file baseline was not resampled");
      assert.equal(ledger.pre_cutover_db_digest, incomplete.pre_cutover_db_digest, "source content baseline was not resampled");
      const ledgerBytes = fs.readFileSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), "utf8");
      const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(second.status, ENGINE.EXIT_MANUAL, `second recover stays manual: ${combinedOutput(second)}`);
      assert.equal(fs.readFileSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), "utf8"), ledgerBytes, "manual re-entry does not rewrite ledger");
    } finally {
      fs.rmSync(scene.work, { recursive: true, force: true });
    }
  }

  // 2. A completed backup's metadata is deleted after the backed-up result
  // was recorded: recovery must refuse and preserve the directory unchanged.
  {
    const scene = await setupScene("recover-backup-metadata-missing", "0.1.0");
    try {
      const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
      const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
      await interruptUpgrade(bExtract, bArchive, scene, "backed-up");
      const ledger = readLedger(scene);
      assert.ok(ledger.steps["backed-up"].result_at && !ledger.steps.prepared?.result_at, "backup result recorded before preparation");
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
      fs.rmSync(scene.work, { recursive: true, force: true });
    }
  }
});


test("active-service verified recovery completes read-only without stopping the running service", async () => {
  await withScene("service-verified-recovery", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const active = await prepareActiveServiceScene(scene, "verified");
    try {
      const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
      const child = spawnServiceUpgradeChild(bExtract, bArchive, scene, true, active.runtimeDir, active.stub, {
        NEXCAB_FIXTURE_POINT: "verified",
      });
      await expectInterruption(child, "verified", 190000);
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
      await active.stub.stopDaemon().catch(() => {});
      stopTestDaemonPid(active.daemon.pid);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "lock did not free").catch(() => {});
    }
  });
});


async function refuseManagedWalChange(duringObservation) {
  const timing = duringObservation ? "during-observation" : "before-recovery";
  await withScene(`service-verified-wal-${timing}`, WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const configHome = path.join(scene.homeRoot, ".config");
    const inheritedConfigHome = process.env.XDG_CONFIG_HOME;
    let preparing;
    try {
      // The fixture writes its stub unit before awaiting daemon readiness.
      process.env.XDG_CONFIG_HOME = configHome;
      preparing = prepareActiveServiceScene(scene, "verified-wal");
    } finally {
      if (inheritedConfigHome === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = inheritedConfigHome;
    }
    const active = await preparing;
    const serviceEnv = {
      PATH: `${active.stub.binDir}:${process.env.PATH}`,
      XDG_CONFIG_HOME: configHome,
      XDG_RUNTIME_DIR: active.runtimeDir,
    };
    let recoveryChild;
    try {
      const child = spawnServiceUpgradeChild(bExtract, bArchive, scene, true, active.runtimeDir, active.stub, {
        ...serviceEnv,
        NEXCAB_FIXTURE_POINT: "verified",
      });
      await expectInterruption(child, "verified", 190000);
      const interrupted = readLedger(scene);
      assert.equal(interrupted.phase, "in-progress");
      assert.ok(interrupted.steps.verified.result_at && !interrupted.steps.completed);
      assert.match(interrupted.post_verified_snapshot_sha256, /^[0-9a-f]{64}$/);
      const pid = active.stub.readPid();
      assert.ok(pid, "verified managed service running");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "held");

      const wal = scene.dbPath + "-wal";
      const shm = scene.dbPath + "-shm";
      const initialWal = fileSha256(wal);
      const baseline = interrupted.post_verified_db_sha256;
      assert.equal(fileSha256(scene.dbPath), baseline);
      const shmInode = fs.statSync(shm).ino;
      const stateBefore = sampleSceneState(scene);
      const layoutBefore = programLayout(scene);
      const lifecycleCalls = () => active.stub.readLog().match(/(?:start|stop) nexcab\.service/g) || [];
      const callsBefore = lifecycleCalls();
      const nodeId = "91".repeat(32);
      const alias = "wal-after-verified.lan";
      const readAlias = (db) => db.prepare("SELECT alias FROM local_aliases WHERE node_id = ?").get(nodeId)?.alias;
      const ready = path.join(scene.work, "owner-recheck");
      const proceed = path.join(scene.work, "owner-recheck-proceed");
      let stdout = "";
      let stderr = "";
      let closed;
      if (duringObservation) {
        recoveryChild = spawnNative(recoverArgs(scene), {
          detached: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            HOME: scene.homeRoot,
            ...serviceEnv,
            NEXCAB_FIXTURE_POINT: "managed-wal-owner-recheck",
            TEST_FIXTURE_READY: ready,
            TEST_FIXTURE_CONTINUE: proceed,
          },
        });
        recoveryChild.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
        recoveryChild.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
        closed = once(recoveryChild, "close");
        await waitFor(
          () => fs.existsSync(ready) || recoveryChild.exitCode !== null || recoveryChild.signalCode !== null,
          30000,
          "recovery did not reach the post-snapshot ownership check",
        );
        assert.ok(fs.existsSync(ready), stdout + stderr);
      }

      const write = runInstalledCli(scene.installDir, active.runtimeDir, ["node", "alias", nodeId, alias]);
      assert.equal(write.status, 0, combinedOutput(write));
      const walDigest = fileSha256(wal);
      if (recoveryChild) fs.writeFileSync(proceed, "");
      assert.notEqual(walDigest, initialWal, "the WAL changed");
      assert.ok(fs.statSync(wal).size > 32, "the committed write left WAL frames");
      assert.equal(fileSha256(scene.dbPath), baseline, "the committed write has not reached the main file");

      let recover;
      if (recoveryChild) {
        const { code } = await waitChildExit(recoveryChild, 30000);
        await closed;
        recover = { status: code, stdout, stderr };
      } else {
        recover = runUpgradeTool(bExtract, recoverArgs(scene), scene, serviceEnv);
      }
      assert.equal(recover.status, ENGINE.EXIT_MANUAL, combinedOutput(recover));
      assert.match(combinedOutput(recover), duringObservation
        ? /managed database changed during inspection/
        : /live database no longer matches the recorded post-verification baseline/);
      const manual = readLedger(scene);
      assert.equal(manual.phase, "needs-manual");
      assert.equal(manual.failure.step, "recover");
      assert.ok(manual.failure.manual_path);
      assert.deepEqual(manual.steps.verified, interrupted.steps.verified);
      assert.ok(!manual.steps.completed);
      assert.equal(manual.post_verified_db_sha256, baseline);
      assert.equal(manual.post_verified_snapshot_sha256, interrupted.post_verified_snapshot_sha256);

      assert.deepEqual(sampleSceneState(scene), stateBefore, "the main database, program and backup are preserved");
      assert.deepEqual(programLayout(scene), layoutBefore, "retained program artifacts are untouched");
      assert.equal(fileSha256(wal), walDigest, "the committed WAL frames are untouched");
      assert.equal(fs.statSync(shm).ino, shmInode, "the existing WAL index is preserved");
      assert.equal(active.stub.readPid(), pid, "the managed PID is unchanged");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "held");
      assert.deepEqual(lifecycleCalls(), callsBefore, "recovery did not start or stop the service");

      const reader = new DatabaseSync(scene.dbPath, { readOnly: true });
      try {
        assert.equal(readAlias(reader), alias, "an independent reader sees the retained committed row");
      } finally {
        reader.close();
      }
    } finally {
      if (recoveryChild && recoveryChild.exitCode === null && recoveryChild.signalCode === null) {
        killProcessGroup(recoveryChild);
        await waitChildExit(recoveryChild, 5000);
      }
      await active.stub.stopDaemon().catch(() => {});
      stopTestDaemonPid(active.daemon.pid);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "lock did not free").catch(() => {});
    }
  });
}

test("active-service verified recovery refuses a WAL-only commit before recovery", () => refuseManagedWalChange(false));
test("active-service verified recovery refuses a WAL-only commit during the ownership recheck", () => refuseManagedWalChange(true));


test("active-service verified recovery refuses an untrusted lock holder as manual", async () => {
  await withScene("service-verified-foreign", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const active = await prepareActiveServiceScene(scene, "verified-foreign");
    try {
      const child = spawnServiceUpgradeChild(bExtract, bArchive, scene, true, active.runtimeDir, active.stub, {
        NEXCAB_FIXTURE_POINT: "verified",
      });
      await expectInterruption(child, "verified", 190000);
      const killedLedger = readLedger(scene);
      assert.ok(killedLedger.steps.verified.result_at && !killedLedger.steps.completed, "verification recorded before completion");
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
      await active.stub.stopDaemon().catch(() => {});
      stopTestDaemonPid(active.daemon.pid);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "lock did not free").catch(() => {});
    }
  });
});

test("terminal recover and status re-entry perform no file writes and create no lock files", async () => {
  await withScene("recover-terminal-readonly", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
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
