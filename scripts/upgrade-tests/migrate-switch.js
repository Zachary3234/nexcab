"use strict";

// migrate-switch domain tests for the NexCab upgrade tool. Run through scripts/test-upgrade.js.

const { spawn } = require("node:child_process");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const {
  ENGINE,
  OPS,
  fileSha256,
  run,
  buildLinuxPackage,
  extractArchive,
  buildSuccessorPackage,
  freeGatewayPort,
  prepareRuntime,
  startDaemon,
  runInstalledCli,
  waitForStatus,
  stopDaemon,
  install,
  dbSnapshot,
  configDigest,
  setupScene,
  runUpgrade,
  parseUpgradeJson,
  readLedger,
  waitFor,
  combinedOutput,
  runUpgradeTool,
  recoverArgs,
  spawnUpgradeChild,
  killProcessGroup,
  killWhenLedgerMatches,
  waitChildExit,
  programLayout,
  withScene,
  CRASH_SUCCESSOR_SPEC,
  prepareSwitchState,
  tcpConnect,
  businessState,
  UPSTREAM_HTTP_SCRIPT,
  setupBusinessScene,
} = require("../upgrade-test-fixture.js");


test("same-version replacement completes and preserves business state", async () => {
  await withScene("replace-success", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    const result = runUpgrade(bExtract, bArchive, scene);
    const report = parseUpgradeJson(result.stdout);
    assert.equal(result.status, ENGINE.EXIT_OK, `replacement upgrade exit ${result.status}: ${result.stderr}\n${result.stdout}`);
    assert.equal(report && report.path_kind, "replacement");

    const ledger = readLedger(scene);
    assert.equal(ledger && ledger.phase, "completed");
    assert.ok(
      !fs.existsSync(path.join(scene.home, "data", ".nexcab-upgrade-incomplete")),
      "the persistent upgrade guard is removed after completion",
    );

    // Program replaced, backup kept, business state preserved. The
    // verification daemon re-publishes the local directory when it starts, so
    // local_directory_publications legitimately changes (a monotonic update,
    // not business loss); every other protected table must be byte-identical.
    assert.ok(fs.existsSync(path.join(scene.installDir, "bin", "nexcabd")), "program dir survived");
    const backups = fs.readdirSync(path.join(scene.prefix, "backups"));
    assert.equal(backups.length, 1, "exactly one backup kept");
    const after = dbSnapshot(scene.dbPath);
    assert.equal(after.node_id, scene.before.nodeId, "node id preserved");
    const PUBLICATION = "local_directory_publications";
    const withoutPublication = (tables) =>
      Object.fromEntries(Object.entries(tables).filter(([name]) => name !== PUBLICATION));
    assert.deepEqual(
      withoutPublication(after.tables),
      withoutPublication(scene.before.tables),
      "protected tables (except the re-published local directory) byte-identical",
    );
    assert.ok(
      (after.tables[PUBLICATION] || { rows: 0 }).rows >= (scene.before.tables[PUBLICATION] || { rows: 0 }).rows,
      "the local directory publication was not lost",
    );
    assert.equal(configDigest(scene.configPath), scene.before.config, "config preserved");

    // --status reports the completed operation.
    const status = run("bash", [path.join(bExtract, "upgrade.sh"), "--status", "--prefix", scene.prefix, "--home", scene.home, "--json"], {
      env: { ...process.env, HOME: scene.homeRoot },
    });
    const statusReport = parseUpgradeJson(status.stdout);
    assert.equal(status.status, ENGINE.EXIT_OK);
    assert.equal(statusReport && statusReport.ledger && statusReport.ledger.phase, "completed");
  });
});


test("successor verification failure keeps the switched database and backup for manual recovery (no rollback)", async () => {
  await withScene("successor-manual", "0.1.0", async (scene) => {
    const bArchive = buildSuccessorPackage(scene.work, "successor", {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 2,
      plan: [{ version: 2, name: "fixture_upgrade_marker", sql: "CREATE TABLE fixture_upgrade_marker (id INTEGER PRIMARY KEY, note TEXT)" }],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    const result = runUpgrade(bExtract, bArchive, scene);
    // The production FullV1 binary rejects the migrated (v2) database after
    // the cutover; automatic rollback is not performed. The switched database
    // and backup are preserved and the operation goes to manual recovery.
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `successor upgrade exit ${result.status}: ${result.stderr}\n${result.stdout}`);
    assert.match(combinedOutput(result), /automatic rollback|manual recovery|did not verify|rejected the database format/i);

    const ledger = readLedger(scene);
    assert.equal(ledger && ledger.phase, "needs-manual");

    // The switched schema-v2 database and the pre-upgrade backup are kept for
    // inspection/manual handling; no old database/program was restored.
    const after = dbSnapshot(scene.dbPath);
    assert.equal(after.node_id, scene.before.nodeId, "node id preserved in the switched database");
    assert.equal(ENGINE.dbInfo(scene.dbPath).user_version, 2, "the switched database is preserved (not rolled back)");
    assert.ok(fs.existsSync(ledger.backup_dir), "backup preserved for manual recovery");
    assert.ok(ledger.artifacts.old_program && fs.existsSync(ledger.artifacts.old_program), "old program directory preserved for explicit cleanup");
  });
});


test("config transform failure leaves the original config untouched", async () => {
  await withScene("transform-fail", "0.1.0", async (scene) => {
    const configBefore = configDigest(scene.configPath);
    const dbBefore = fileSha256(scene.dbPath);
    const bArchive = buildSuccessorPackage(scene.work, "transform-fail", {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 2,
      plan: [{ version: 2, name: "fixture_marker", sql: "CREATE TABLE fixture_upgrade_marker (id INTEGER PRIMARY KEY)" }],
      transform: "import sys\nsys.stderr.write('forced config transform failure\\n')\nsys.exit(7)\n",
      expectRootKeys: ["daemon", "fixture"],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    const result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_BLOCKED, `config-transform-fail exit ${result.status}: ${result.stderr}\n${result.stdout}`);
    // Original config and database untouched; no cutover happened.
    assert.equal(configDigest(scene.configPath), configBefore, "original config untouched");
    assert.equal(fileSha256(scene.dbPath), dbBefore, "original database untouched");
    const dbInfo = ENGINE.dbInfo(scene.dbPath);
    assert.equal(dbInfo.user_version, 1, "live database still schema v1");
  });
});


test("mid-DDL migration failure leaves the original database untouched", async () => {
  await withScene("ddl-fail", "0.1.0", async (scene) => {
    const dbBefore = fileSha256(scene.dbPath);
    const bArchive = buildSuccessorPackage(scene.work, "ddl-fail", {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 2,
      // The second statement collides with the first, forcing a mid-plan error;
      // the driver must roll the whole transaction back.
      plan: [{ version: 2, name: "bad_ddl", sql: "CREATE TABLE ok_table (id INTEGER); CREATE TABLE ok_table (id INTEGER)" }],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    const result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_BLOCKED, `ddl-fail exit ${result.status}: ${result.stderr}\n${result.stdout}`);
    assert.equal(fileSha256(scene.dbPath), dbBefore, "original database untouched by a failed migration");
    const dbInfo = ENGINE.dbInfo(scene.dbPath);
    assert.equal(dbInfo.user_version, 1, "live database still schema v1");
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "failed");
    const staged = ledger.artifacts.db_stage;
    assert.equal(ENGINE.dbInfo(staged).user_version, 1, "staged database preserved at v1");
    assert.ok(!ENGINE.verifyDb(staged).tables.includes("ok_table"), "the first DDL was rolled back");
    assert.ok(fs.existsSync(ledger.backup_dir), "backup retained");
  });
});


test("post-migration structural and semantic faults block the cutover and keep the original database", async () => {
  await withScene("structure-faults", "0.1.0", async (scene) => {
    const bArchive = buildSuccessorPackage(scene.work, "structure-faults", {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 2,
      plan: [{ version: 2, name: "fixture_marker", sql: "CREATE TABLE fixture_upgrade_marker (id INTEGER PRIMARY KEY)" }],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const cases = [
      { label: "missing table", sql: "DROP TABLE invites", expect: /table invites is missing/ },
      { label: "missing index", sql: "DROP INDEX tcp_mappings_port_unique", expect: /TCP mapping port index is missing/ },
      { label: "identity changed", sql: `UPDATE local_identity SET node_id = '${"b".repeat(64)}'`, expect: /local_identity changed/ },
      { label: "protected table changed", sql: "DELETE FROM invites", expect: /table invites changed/ },
    ];
    const initialSnapshot = dbSnapshot(scene.dbPath);
    const dbBefore = fileSha256(scene.dbPath);
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    for (const item of cases) {
      const result = runUpgrade(bExtract, bArchive, scene, [], { NEXCAB_TEST_MIGRATE_EXTRA_SQL: item.sql });
      assert.equal(result.status, ENGINE.EXIT_BLOCKED, `${item.label}: expected exit 3, got ${result.status}: ${combinedOutput(result)}`);
      assert.match(combinedOutput(result), item.expect, `${item.label}: expected error text not found`);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `${item.label}: original database untouched`);
      assert.equal(ENGINE.dbInfo(scene.dbPath).user_version, 1, `${item.label}: live schema still v1`);
      assert.deepEqual(dbSnapshot(scene.dbPath), initialSnapshot, `${item.label}: live business state untouched`);
      const layout = programLayout(scene);
      assert.equal(layout.oldDirs.length, 0, `${item.label}: no cutover occurred`);
      assert.ok(layout.stages.length >= 1, `${item.label}: staged program preserved for inspection`);
      const dataStages = fs.readdirSync(path.join(scene.home, "data")).filter((name) => name.startsWith(".nexcab-upgrade-"));
      assert.ok(dataStages.length >= 1, `${item.label}: staged database preserved for inspection`);
      // Test orchestration only: remove the failed ledger this scenario
      // created so the next independent fault case can start fresh (the
      // production tool refuses to overwrite a non-terminal ledger).
      fs.rmSync(stateFile, { force: true });
    }
  });
});


test("business state survives upgrade, successor failure keeps it, and the real daemon works", async () => {
  const scene = await setupBusinessScene("business-state");
  let upstream = null;
  let daemon = null;
  try {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `business upgrade failed: ${combinedOutput(upgrade)}`);
    assert.equal(readLedger(scene).phase, "completed");
    let stateAfterUpgrade = businessState(scene.dbPath, scene);
    assert.deepEqual(stateAfterUpgrade.invites, scene.before.business.invites, "consumed invite state preserved (not resurrected)");
    assert.ok(stateAfterUpgrade.invites.every((row) => row[1] === "consumed"), "no invite returned to pending");
    assert.deepEqual(stateAfterUpgrade.revoked_relation, scene.before.business.revoked_relation, "revoked relation preserved (not resurrected)");
    assert.equal(stateAfterUpgrade.revoked_relation[0], "revoked");
    assert.deepEqual(stateAfterUpgrade.watermark, scene.before.business.watermark, "directory watermark preserved (no regression)");
    assert.equal(stateAfterUpgrade.tcp_mappings[0][2], scene.fixedPort, "fixed TCP port preserved");
    assert.equal(stateAfterUpgrade.tcp_mappings[0][3], "manual", "manual TCP mapping mode preserved");
    assert.equal(configDigest(scene.configPath), scene.before.config, "config preserved");

    // Post-upgrade real daemon: management, enrollment, HTTP gateway, TCP
    // listener and clean stop.
    upstream = spawn("python3", ["-c", UPSTREAM_HTTP_SCRIPT, String(scene.upstreamPort)], { stdio: "ignore" });
    await waitFor(() => tcpConnect(scene.upstreamPort), 15000, "upstream fixture server did not listen");
    const runtime2 = fs.mkdtempSync(path.join(os.tmpdir(), "r-"));
    prepareRuntime(runtime2);
    daemon = startDaemon(scene.installDir, scene.home, runtime2);
    const status = await waitForStatus(scene.installDir, runtime2);
    assert.equal(status.status, 0, `post-upgrade daemon did not start: ${status.stderr}`);
    const statusText = runInstalledCli(scene.installDir, runtime2, ["status"]).stdout;
    assert.match(statusText, new RegExp(`node_id: ${scene.before.nodeId}`), "management status reports the same identity");
    assert.match(statusText, /schema_version: 1/);
    const serviceList = runInstalledCli(scene.installDir, runtime2, ["service", "list"]);
    assert.equal(serviceList.status, 0, `service list failed: ${serviceList.stderr}`);
    assert.match(serviceList.stdout, /group: web/);
    const mappingShow = runInstalledCli(scene.installDir, runtime2, ["service", "show", `${scene.peer}:${scene.entry}`]);
    assert.equal(mappingShow.status, 0, `service show mapping failed: ${mappingShow.stderr}`);
    assert.match(mappingShow.stdout, new RegExp(`assigned_port: ${scene.fixedPort}`));
    assert.match(mappingShow.stdout, /mode: manual/);
    const newInvite = runInstalledCli(scene.installDir, runtime2, ["invite", "--mode", "mutual", "--ttl", "600"]);
    assert.equal(newInvite.status, 0, `post-upgrade enrollment invite failed: ${newInvite.stderr}`);
    const http = run("python3", ["-c", `
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=10) as response:
    print(response.status)
    print(response.read().decode())
`, `http://127.0.0.1:${scene.gatewayPort}/api/web/hello`]);
    assert.equal(http.status, 0, `gateway HTTP request failed: ${http.stderr}`);
    assert.match(http.stdout, /200/);
    assert.match(http.stdout, /fixture-upstream-ok/);
    assert.ok(tcpConnect(scene.fixedPort), "fixed TCP mapping listener is bound by the real daemon");
    await stopDaemon(daemon, scene.lockPath);
    assert.equal(daemon.exitCode, 0, `real daemon did not stop cleanly with SIGTERM: code=${daemon.exitCode} signal=${daemon.signalCode}`);
    daemon = null;

    // Successor attempt on the same business state: migration fails
    // verification against the FullV1 target; no rollback is performed. The
    // switched schema-v2 database preserves consumed/revoked/watermark/fixed
    // port business state and the backup remains intact for manual recovery.
    const stateBeforeSuccessor = businessState(scene.dbPath, scene);
    const successorArchive = buildSuccessorPackage(scene.work, "business-successor", CRASH_SUCCESSOR_SPEC);
    const successorExtract = extractArchive(successorArchive, path.join(scene.work, "extract-successor"));
    const successor = runUpgrade(successorExtract, successorArchive, scene);
    assert.equal(successor.status, ENGINE.EXIT_MANUAL, `successor failure exit ${successor.status}: ${combinedOutput(successor)}`);
    const successorLedger = readLedger(scene);
    assert.equal(successorLedger.phase, "needs-manual");
    const stateAfterSuccessor = businessState(scene.dbPath, scene);
    assert.deepEqual(stateAfterSuccessor, stateBeforeSuccessor, "consumed invite, revoked relation, watermark and fixed port preserved in the switched database");
    const consumedNonce = scene.before.business.invites[0][0];
    const consumedRow = stateAfterSuccessor.invites.find((row) => row[0] === consumedNonce);
    assert.ok(consumedRow && consumedRow[1] === "consumed", "switched database did not resurrect the consumed invite");
    assert.equal(stateAfterSuccessor.revoked_relation[0], "revoked", "switched database did not revive revoked relations");
    assert.equal(stateAfterSuccessor.watermark[0], 7, "switched database did not regress the watermark");
    assert.equal(stateAfterSuccessor.tcp_mappings[0][2], scene.fixedPort, "switched database did not lose the fixed TCP port");
    assert.ok(fs.existsSync(successorLedger.backup_dir), "source backup preserved for manual recovery");
    assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "instance stopped after verification failure");
  } finally {
    if (daemon) {
      try {
        await stopDaemon(daemon, scene.lockPath);
      } catch {
        // Best effort cleanup.
      }
    }
    if (upstream) {
      try {
        upstream.kill("SIGKILL");
      } catch {
        // Already gone.
      }
    }
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("migration cutover re-entry refuses to replace a newer database committed after a kill", async () => {
  const scene = await setupScene("migration-baseline-reentry", "0.1.0");
  let child = null;
  try {
    const bArchive = buildSuccessorPackage(scene.work, "migration-baseline-reentry", CRASH_SUCCESSOR_SPEC);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    child = spawnUpgradeChild(bExtract, bArchive, scene, { NEXCAB_TEST_MIGRATE_LOG: path.join(scene.work, "driver.log") });
    child.stdout.resume();
    child.stderr.resume();
    await killWhenLedgerMatches(
      child,
      scene,
      (ledger) => {
        const s = ledger && ledger.steps;
        if (!(s && s.migrated && s.migrated.result_at && s.switched && s.switched.intent_at && !s.switched.result_at && !ledger.commit_point_at)) {
          return false;
        }
        if (!ledger.artifacts || !ledger.artifacts.old_program) return true;
        return !fs.existsSync(ledger.artifacts.old_program) && !ledger.switch_progress;
      },
      180000,
      "migration-baseline-reentry",
    );
    const killed = await waitChildExit(child, 30000);
    assert.equal(killed.signal, "SIGKILL", "upgrade was not force-killed between migration and the cutover");
    child = null;
    const ledgerAfterKill = readLedger(scene);
    assert.ok(ledgerAfterKill.pre_cutover_db_sha256, "backup baseline frozen in the ledger");
    assert.equal(ledgerAfterKill.pre_cutover_db_sha256, fileSha256(scene.dbPath), "precondition: live database equals backup baseline");
    assert.ok(fs.existsSync(path.join(scene.installDir, "bin", "nexcabd")), "program not switched before the kill");
    assert.match(
      fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"),
      /NEXCAB_VERSION='0\.1\.0'/,
      "original program still installed before the kill",
    );
    const backupDir = ledgerAfterKill.backup_dir;
    const backupDbSha = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));

    // Real daemon starts on the original schema-1 database, commits new
    // business state and exits; the migrated staged copy is older.
    const runtimeDir = fs.mkdtempSync(path.join(os.tmpdir(), "r-"));
    prepareRuntime(runtimeDir);
    const daemon = startDaemon(scene.installDir, scene.home, runtimeDir);
    let newDbSha;
    try {
      const status = await waitForStatus(scene.installDir, runtimeDir);
      assert.equal(status.status, 0, `post-kill daemon did not start: ${combinedOutput(status)}`);
      const invite = runInstalledCli(scene.installDir, runtimeDir, ["invite", "--mode", "outbound", "--ttl", "600"]);
      assert.equal(invite.status, 0, `post-kill write failed: ${combinedOutput(invite)}`);
      for (const suffix of ["-wal", "-shm", "-journal"]) fs.rmSync(`${scene.dbPath}${suffix}`, { force: true });
      newDbSha = fileSha256(scene.dbPath);
    } finally {
      await stopDaemon(daemon, scene.lockPath);
    }
    assert.notEqual(newDbSha, ledgerAfterKill.pre_cutover_db_sha256, "post-kill write changed the live database");

    for (let attempt = 1; attempt <= 2; attempt += 1) {
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(
        recover.status,
        ENGINE.EXIT_MANUAL,
        `recover attempt ${attempt} must refuse the stale cutover and exit 4: ${combinedOutput(recover)}`,
      );
      assert.match(combinedOutput(recover), /interrupted during or after the switch|manual recovery/i);
      const ledger = readLedger(scene);
      assert.equal(ledger.phase, "needs-manual", `attempt ${attempt}: needs-manual`);
      assert.equal(ledger.commit_point_at || null, null, `attempt ${attempt}: cutover did not commit`);
      assert.equal(fileSha256(scene.dbPath), newDbSha, `attempt ${attempt}: newer database preserved`);
      assert.equal(ENGINE.dbInfo(scene.dbPath).user_version, 1, `attempt ${attempt}: live schema unchanged`);
      assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupDbSha, `attempt ${attempt}: backup preserved`);
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", `attempt ${attempt}: service kept stopped`);
      assert.match(
        fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"),
        /NEXCAB_VERSION='0\.1\.0'/,
        `attempt ${attempt}: program remains the bootable original`,
      );
    }
  } finally {
    killProcessGroup(child);
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("migration config transform moves the gateway and verification probes the post-switch address", async () => {
  await withScene("gateway-transform", "0.1.0", async (scene) => {
    const oldPort = scene.gatewayPort;
    let newPort = await freeGatewayPort();
    if (newPort === oldPort) newPort = await freeGatewayPort();
    const transform = `import pathlib, sys\ntext = pathlib.Path(sys.argv[1]).read_text()\ntext = text.replace("127.0.0.1:${oldPort}", "127.0.0.1:${newPort}")\npathlib.Path(sys.argv[1]).write_text(text)\n`;
    const bArchive = buildSuccessorPackage(scene.work, "gateway-transform", {
      version: "0.1.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 1,
      plan: [],
      transform,
      expectRootKeys: ["daemon"],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade with gateway transform failed: ${combinedOutput(upgrade)}`);
    const configText = fs.readFileSync(scene.configPath, "utf8");
    assert.match(configText, new RegExp(`gateway = "127\\.0\\.0\\.1:${newPort}"`), "transformed config switched in place");
    assert.equal(readLedger(scene).phase, "completed");
  });
});


// --- review r10: cutover progress=3, service re-entry, active full restore,
// frozen permission evidence, service policy on restore, CLI --service re-entry ---

test("migration cutover progress=3 re-entry validates pre_db and live database evidence", async () => {
  for (const variant of ["tampered-pre-db", "recreated-live-db", "companion-file"]) {
    await withScene(`cutover-p3-${variant}`, "0.1.0", async (scene) => {
      const bArchive = buildSuccessorPackage(scene.work, `p3-${variant}`, CRASH_SUCCESSOR_SPEC);
      const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
      const state = prepareSwitchState(scene, bArchive, bExtract);
      try {
        fs.renameSync(state.ctx.programDir, state.oldProgram);
        fs.renameSync(state.staging.programStage, state.ctx.programDir);
        fs.renameSync(state.ctx.dbPath, state.preDb);
        state.ledger.switch_progress = 3;
        OPS.__test.saveLedger(state.ctx, state.ledger);
        const backupDb = path.join(state.ledger.backup_dir, "home", "data", "nexcab.sqlite");
        const backupDbSha = fileSha256(backupDb);
        const stageDbSha = fileSha256(state.staging.dbStage);
        let expectedPreSha = fileSha256(state.preDb);
        let expectedLiveSha = null;
        if (variant === "tampered-pre-db") {
          const mutate = run("python3", ["-c", `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
current = conn.execute("PRAGMA application_id").fetchone()[0]
conn.execute("PRAGMA application_id = %d" % (current ^ 1))
conn.commit()
conn.close()
`, state.preDb]);
          assert.equal(mutate.status, 0, `pre-db tamper failed: ${mutate.stderr}`);
          for (const suffix of ["-wal", "-shm", "-journal"]) fs.rmSync(`${state.preDb}${suffix}`, { force: true });
          expectedPreSha = fileSha256(state.preDb);
          assert.notEqual(expectedPreSha, state.ledger.pre_cutover_db_sha256, "precondition: pre_db no longer matches baseline");
        } else if (variant === "recreated-live-db") {
          fs.copyFileSync(state.preDb, state.ctx.dbPath);
          fs.chmodSync(state.ctx.dbPath, 0o600);
          expectedLiveSha = fileSha256(state.ctx.dbPath);
        } else {
          fs.writeFileSync(`${state.ctx.dbPath}-wal`, Buffer.from([1, 2, 3]), { mode: 0o600 });
        }
        for (let attempt = 1; attempt <= 2; attempt += 1) {
          const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
          assert.equal(recover.status, ENGINE.EXIT_MANUAL, `${variant} attempt ${attempt}: must exit 4: ${combinedOutput(recover)}`);
          assert.match(
            combinedOutput(recover),
            /interrupted during or after the switch|manual recovery/i,
            `${variant} attempt ${attempt}: unexpected refusal reason`,
          );
          const ledger = readLedger(scene);
          assert.equal(ledger.phase, "needs-manual", `${variant} attempt ${attempt}: needs-manual`);
          assert.equal(ledger.commit_point_at || null, null, `${variant} attempt ${attempt}: no commit point`);
          assert.equal(ledger.switch_progress, 3, `${variant} attempt ${attempt}: checkpoint preserved`);
          assert.equal(fileSha256(backupDb), backupDbSha, `${variant} attempt ${attempt}: backup preserved`);
          assert.equal(fileSha256(state.staging.dbStage), stageDbSha, `${variant} attempt ${attempt}: staged database preserved`);
          assert.equal(fileSha256(state.preDb), expectedPreSha, `${variant} attempt ${attempt}: pre_db preserved`);
          if (variant === "recreated-live-db") {
            assert.equal(fileSha256(state.ctx.dbPath), expectedLiveSha, `${variant} attempt ${attempt}: recreated live database preserved`);
          } else {
            assert.ok(!fs.existsSync(state.ctx.dbPath), `${variant} attempt ${attempt}: no database switch happened`);
          }
          if (variant === "companion-file") {
            assert.ok(fs.existsSync(`${state.ctx.dbPath}-wal`), `${variant} attempt ${attempt}: companion file preserved`);
          }
          assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", `${variant} attempt ${attempt}: instance kept stopped`);
        }
      } finally {
        fs.rmSync(state.workDir, { recursive: true, force: true });
      }
    });
  }
});

test("pre-switch recovery refuses tampered staged inputs and same-format source changes", async () => {
  const makePrepared = async (label, { successor, transform }) => {
    const scene = await setupScene(label, "0.1.0");
    const archive = transform
      ? buildSuccessorPackage(scene.work, label, {
          version: "0.1.0",
          fromVersions: ["0.1.0"],
          schemaFrom: 1,
          schemaTo: 1,
          plan: [],
          transform,
          expectRootKeys: ["daemon"],
        })
      : successor
        ? buildSuccessorPackage(scene.work, label, CRASH_SUCCESSOR_SPEC)
        : buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
    const state = prepareSwitchState(scene, archive, extract);
    // Recreate the exact window after the migrated result was recorded but
    // before any switch intent was recorded.
    if (state.ledger.steps && state.ledger.steps.switched) delete state.ledger.steps.switched;
    state.ledger.switch_progress = 0;
    state.ledger.commit_point_at = null;
    OPS.__test.saveLedger(state.ctx, state.ledger);
    return { scene, archive, extract, state };
  };
  const runNegative = (ctx, scene, extract, tamper, expected) => {
    const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
    const backupDir = ctx.state.ledger.backup_dir;
    const metadataSha = fileSha256(path.join(backupDir, "metadata.json"));
    tamper();
    const liveDbSha = fileSha256(scene.dbPath);
    const result = runUpgradeTool(extract, recoverArgs(scene), scene);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `${ctx.label}: expected exit 4: ${combinedOutput(result)}`);
    assert.match(combinedOutput(result), expected, `${ctx.label}: refusal reason`);
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "needs-manual", `${ctx.label}: ledger needs-manual`);
    assert.equal(fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"), installRecord, `${ctx.label}: installed program unchanged`);
    assert.equal(fileSha256(scene.dbPath), liveDbSha, `${ctx.label}: live database unchanged`);
    assert.equal(fileSha256(path.join(backupDir, "metadata.json")), metadataSha, `${ctx.label}: backup metadata unchanged`);
    assert.ok(!fs.existsSync(ctx.state.oldProgram), `${ctx.label}: no switch occurred`);
  };

  // 1. Staged migrated database business row changed after the migrated result.
  {
    const prepared = await makePrepared("staged-db-tamper", { successor: true, transform: null });
    try {
      runNegative(
        { ...prepared, label: "staged-db" },
        prepared.scene,
        prepared.extract,
        () => {
          const mutate = run("python3", ["-c", `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
row = conn.execute("SELECT rowid FROM invites ORDER BY rowid LIMIT 1").fetchone()
if row:
    conn.execute("UPDATE invites SET state = 'consumed', applicant = 'staged-tamper', operation_id = 'staged-tamper' WHERE rowid = ?", (row[0],))
else:
    conn.execute("INSERT INTO invites (nonce_hash, mode, expires_at, state, applicant, operation_id) VALUES ('staged-tamper', 'mutual', 9999999999, 'consumed', 'staged-tamper', 'staged-tamper')")
conn.commit()
conn.close()
`, prepared.state.staging.dbStage]);
          assert.equal(mutate.status, 0, `precondition: staged db tamper failed: ${mutate.stderr}`);
        },
        /staged database|post-migration|content digest|digest/i,
      );
    } finally {
      fs.rmSync(prepared.scene.work, { recursive: true, force: true });
    }
  }

  // 2. Staged program file changed after the prepared result.
  {
    const prepared = await makePrepared("staged-program-tamper", { successor: false, transform: null });
    try {
      runNegative(
        { ...prepared, label: "staged-program" },
        prepared.scene,
        prepared.extract,
        () => fs.appendFileSync(path.join(prepared.state.staging.programStage, "bin", "nexcab"), "\n# tampered\n"),
        /staged program/i,
      );
    } finally {
      fs.rmSync(prepared.scene.work, { recursive: true, force: true });
    }
  }

  // 3. Staged transformed config changed after the prepared result.
  {
    const prepared = await makePrepared("staged-config-tamper", { successor: true, transform: "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[1]).read_text())" });
    try {
      assert.ok(prepared.state.staging.configStage, "precondition: staged config exists");
      runNegative(
        { ...prepared, label: "staged-config" },
        prepared.scene,
        prepared.extract,
        () => fs.appendFileSync(prepared.state.staging.configStage, "\n# staged config tampered\n"),
        /staged config/i,
      );
    } finally {
      fs.rmSync(prepared.scene.work, { recursive: true, force: true });
    }
  }

  // 4. Same-format replacement: live source database changed after backup.
  {
    const prepared = await makePrepared("same-format-baseline", { successor: false, transform: null });
    try {
      runNegative(
        { ...prepared, label: "same-format-baseline" },
        prepared.scene,
        prepared.extract,
        () => {
          const mutate = run("python3", ["-c", `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("PRAGMA journal_mode = DELETE")
row = conn.execute("SELECT rowid FROM invites ORDER BY rowid LIMIT 1").fetchone()
if row:
    conn.execute("UPDATE invites SET state = 'consumed', applicant = 'same-format-write', operation_id = 'same-format-write' WHERE rowid = ?", (row[0],))
else:
    conn.execute("INSERT INTO invites (nonce_hash, mode, expires_at, state, applicant, operation_id) VALUES ('same-format-write', 'mutual', 9999999999, 'consumed', 'same-format-write', 'same-format-write')")
conn.commit()
conn.close()
`, prepared.scene.dbPath]);
          assert.equal(mutate.status, 0, `precondition: source db mutation failed: ${mutate.stderr}`);
        },
        /baseline|changed after/i,
      );
    } finally {
      fs.rmSync(prepared.scene.work, { recursive: true, force: true });
    }
  }

  // 5. Same-format replacement: companion file appears beside the source DB.
  {
    const prepared = await makePrepared("same-format-sidecar", { successor: false, transform: null });
    try {
      let sidecar = null;
      runNegative(
        { ...prepared, label: "same-format-sidecar" },
        prepared.scene,
        prepared.extract,
        () => {
          sidecar = `${prepared.scene.dbPath}-wal`;
          fs.writeFileSync(sidecar, Buffer.from("pending"), { mode: 0o600 });
        },
        /companion file/i,
      );
      assert.ok(sidecar && fs.existsSync(sidecar), "companion file evidence is preserved");
    } finally {
      fs.rmSync(prepared.scene.work, { recursive: true, force: true });
    }
  }
});


test("pre-switch recovery rejects a ledger backup digest mismatch without touching the backup", async () => {
  const scene = await setupScene("backup-ledger-digest-mismatch", "0.1.0");
  try {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const state = prepareSwitchState(scene, bArchive, bExtract);
    if (state.ledger.steps && state.ledger.steps.switched) delete state.ledger.steps.switched;
    state.ledger.switch_progress = 0;
    state.ledger.commit_point_at = null;
    state.ledger.backup_manifest_sha256 = "0".repeat(64);
    OPS.__test.saveLedger(state.ctx, state.ledger);
    const backupDir = state.ledger.backup_dir;
    const metadataSha = fileSha256(path.join(backupDir, "metadata.json"));
    const backupDbSha = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));
    const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
    const result = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `ledger backup digest mismatch must exit 4: ${combinedOutput(result)}`);
    assert.match(combinedOutput(result), /backup failed verification|backup evidence|manual recovery/i);
    assert.equal(readLedger(scene).phase, "needs-manual");
    assert.equal(fileSha256(path.join(backupDir, "metadata.json")), metadataSha, "backup metadata is untouched");
    assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupDbSha, "backup database is untouched");
    assert.equal(fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"), installRecord, "installed program unchanged");
    assert.ok(!fs.existsSync(state.oldProgram), "no switch occurred");
  } finally {
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("upgrade uses the controlled archive copy after the original archive path is replaced", async () => {
  await withScene("archive-controlled-copy", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const originalDigest = fileSha256(bArchive);
    const hookPath = path.join(scene.work, "mutate-archive-hook.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
let mutated = false;
function mutate() {
  if (mutated) return;
  mutated = true;
  try { fs.writeFileSync(process.env.NEXCAB_TEST_MUTATE_ARCHIVE, Buffer.from("tampered-after-copy")); } catch {}
}
const originalCopy = fs.copyFileSync.bind(fs);
fs.copyFileSync = function (source, destination, ...rest) {
  const result = originalCopy(source, destination, ...rest);
  if (String(source) === process.env.NEXCAB_TEST_MUTATE_ARCHIVE && String(destination).endsWith("archive.tar.gz")) mutate();
  return result;
};
const originalRead = fs.readFileSync.bind(fs);
fs.readFileSync = function (filePath, ...rest) {
  const result = originalRead(filePath, ...rest);
  if (String(filePath) === process.env.NEXCAB_TEST_MUTATE_ARCHIVE) mutate();
  return result;
};
`,
      { mode: 0o600 },
    );
    const result = runUpgrade(bExtract, bArchive, scene, [], {
      NODE_OPTIONS: `--require ${hookPath}`,
      NEXCAB_TEST_MUTATE_ARCHIVE: bArchive,
    });
    assert.equal(result.status, ENGINE.EXIT_OK, `upgrade from controlled archive copy failed: ${combinedOutput(result)}`);
    assert.equal(readLedger(scene).phase, "completed");
    assert.equal(fs.readFileSync(bArchive, "utf8"), "tampered-after-copy", "precondition: original archive path was replaced after the controlled copy");
    const report = parseUpgradeJson(result.stdout);
    assert.equal(report && report.package && report.package.archive_sha256, originalDigest, "reported digest is the controlled copy digest");
  });
});

test("migrated digest already recorded is never overwritten when the migrated result was not saved", async () => {
  const scene = await setupScene("migrated-digest-window", "0.1.0");
  try {
    const bArchive = buildSuccessorPackage(scene.work, "migrated-digest-window", CRASH_SUCCESSOR_SPEC);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const state = prepareSwitchState(scene, bArchive, bExtract);
    if (state.ledger.steps.switched) delete state.ledger.steps.switched;
    state.ledger.switch_progress = 0;
    state.ledger.commit_point_at = null;
    const migrated = state.ledger.steps.migrated;
    assert.ok(migrated && migrated.intent_at && migrated.result_at, "precondition: migrated result recorded by fixture");
    delete migrated.result_at;
    delete migrated.outcome;
    delete migrated.detail;
    const recordedSha = state.ledger.post_migration_db_sha256;
    const recordedDigest = state.ledger.post_migration_db_digest;
    assert.ok(recordedSha && recordedDigest, "precondition: migration digest already recorded");
    OPS.__test.saveLedger(state.ctx, state.ledger);

    // Change rows in a migrated table that is not a protected V1 business
    // table: schema, identity and protected tables still validate, but the
    // recorded digest must catch the change and must never be resampled.
    const tamper = run("python3", ["-c", `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("INSERT OR REPLACE INTO fixture_upgrade_marker (id, note) VALUES (1, 'changed-after-migrate')")
conn.commit()
conn.close()
`, state.staging.dbStage]);
    assert.equal(tamper.status, 0, `precondition: staged marker table mutation failed: ${tamper.stderr}`);
    const stageSha = fileSha256(state.staging.dbStage);
    const stageBytes = fs.readFileSync(state.staging.dbStage);
    assert.notEqual(stageSha, recordedSha, "precondition: staged database bytes changed");
    const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
    const liveDbSha = fileSha256(scene.dbPath);
    const backupDir = state.ledger.backup_dir;
    const backupMetaSha = fileSha256(path.join(backupDir, "metadata.json"));

    const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(first.status, ENGINE.EXIT_MANUAL, `recorded digest mismatch must exit 4: ${combinedOutput(first)}`);
    assert.match(combinedOutput(first), /digest no longer matches|post-migration baseline|manual recovery/i);
    const ledgerAfterFirst = readLedger(scene);
    assert.equal(ledgerAfterFirst.phase, "needs-manual");
    assert.equal(ledgerAfterFirst.post_migration_db_sha256, recordedSha, "recorded file digest is not overwritten");
    assert.equal(ledgerAfterFirst.post_migration_db_digest, recordedDigest, "recorded content digest is not overwritten");
    assert.equal(fs.readFileSync(state.staging.dbStage).equals(stageBytes), true, "staged migrated copy is preserved unchanged");
    assert.equal(fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"), installRecord, "installed program unchanged");
    assert.equal(fileSha256(scene.dbPath), liveDbSha, "live database unchanged");
    assert.equal(fileSha256(path.join(backupDir, "metadata.json")), backupMetaSha, "backup metadata unchanged");
    assert.ok(!fs.existsSync(state.oldProgram), "no switch occurred");
    assert.ok(!ledgerAfterFirst.steps.migrated || !ledgerAfterFirst.steps.migrated.result_at, "migrated result is still not recorded");

    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const ledgerBytes = fs.readFileSync(stateFile);
    const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(second.status, ENGINE.EXIT_MANUAL, `second re-entry must stay exit 4: ${combinedOutput(second)}`);
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, "needs-manual re-entry does not rewrite the ledger");
    assert.equal(readLedger(scene).post_migration_db_sha256, recordedSha, "recorded digest still unchanged after re-entry");
    assert.equal(fs.readFileSync(state.staging.dbStage).equals(stageBytes), true, "staged copy still unchanged after re-entry");
    assert.equal(fileSha256(scene.dbPath), liveDbSha, "live database still unchanged after re-entry");
  } finally {
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("config transform recovery refuses operator changes to the live config after prepare", async () => {
  const scene = await setupScene("config-origin-tamper", "0.1.0");
  try {
    const transform = "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[1]).read_text())";
    const bArchive = buildSuccessorPackage(scene.work, "config-origin-tamper", {
      version: "0.1.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 1,
      plan: [],
      transform,
      expectRootKeys: ["daemon"],
    });
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const state = prepareSwitchState(scene, bArchive, bExtract);
    if (state.ledger.steps.switched) delete state.ledger.steps.switched;
    state.ledger.switch_progress = 0;
    state.ledger.commit_point_at = null;
    assert.ok(state.ledger.artifacts.config_origin_sha256, "precondition: original config digest frozen at prepare");
    OPS.__test.saveLedger(state.ctx, state.ledger);
    const configStage = state.staging.configStage;
    const stageBytes = fs.readFileSync(configStage);
    fs.appendFileSync(scene.configPath, "\n# operator changed the live config after prepare\n");
    const liveConfigBytes = fs.readFileSync(scene.configPath);
    const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
    const liveDbSha = fileSha256(scene.dbPath);

    const result = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `operator config change must exit 4: ${combinedOutput(result)}`);
    assert.match(combinedOutput(result), /live config changed|original config|manual recovery/i);
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "needs-manual");
    assert.equal(ledger.artifacts.config_origin_sha256, state.ledger.artifacts.config_origin_sha256, "frozen origin digest is not overwritten");
    assert.equal(fs.readFileSync(scene.configPath).equals(liveConfigBytes), true, "operator-modified live config is preserved unchanged");
    assert.equal(fs.readFileSync(configStage).equals(stageBytes), true, "staged config is preserved unchanged");
    assert.equal(fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"), installRecord, "installed program unchanged");
    assert.equal(fileSha256(scene.dbPath), liveDbSha, "live database unchanged");
    assert.ok(!fs.existsSync(state.oldProgram), "no switch occurred");
  } finally {
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("partial switch between program renames recovers via the emitted isolated restore command", async () => {
  const scene = await setupScene("partial-switch-program-rename", "0.1.0");
  let child = null;
  try {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const hookPath = path.join(scene.work, "kill-between-program-renames.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalRename = fs.renameSync.bind(fs);
fs.renameSync = function (source, destination, ...rest) {
  if (
    String(destination) === process.env.KILL_PROGRAM_DEST &&
    /\\.nexcab-upgrade-program-/.test(String(source))
  ) {
    process.kill(process.pid, "SIGKILL");
  }
  return originalRename(source, destination, ...rest);
};
`,
      { mode: 0o600 },
    );
    child = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hookPath}`,
      KILL_PROGRAM_DEST: scene.installDir,
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `upgrade was not killed between the two program renames (code=${killed.code}, signal=${killed.signal})`);
    child = null;
    const partialLedger = readLedger(scene);
    assert.equal(partialLedger.phase, "in-progress");
    assert.ok(partialLedger.steps.switched && partialLedger.steps.switched.intent_at, "switch intent recorded");
    assert.equal(partialLedger.switch_progress, 1, "old program moved aside checkpoint recorded");
    assert.ok(!fs.existsSync(scene.installDir), "current program directory is missing in the partial scene");
    const oldProgramPath = `${scene.installDir}.old-${partialLedger.opid}`;
    assert.ok(fs.existsSync(oldProgramPath), "old program directory is preserved aside");
    const oldProgramManifest = fileSha256(path.join(oldProgramPath, "manifest.json"));
    const backupDir = partialLedger.backup_dir;
    const backupMetaSha = fileSha256(path.join(backupDir, "metadata.json"));
    const backupDbSha = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");

    const recover = runUpgradeTool(bExtract, recoverArgs(scene, { withHome: false }), scene);
    assert.equal(recover.status, ENGINE.EXIT_MANUAL, `partial-switch recover must exit 4: ${combinedOutput(recover)}`);
    const manualLedger = readLedger(scene);
    assert.equal(manualLedger.phase, "needs-manual");
    const manualText = (manualLedger.failure && manualLedger.failure.manual_path) || "";
    const commandLine = manualText.split("\n").find((line) => line.includes("./upgrade.sh --restore-backup"));
    assert.ok(commandLine, `manual path includes the executable shell command line: ${manualText}`);
    const shellCommand = commandLine.slice(commandLine.indexOf("./upgrade.sh"));
    const parsedCommand = run("python3", ["-c", "import json, shlex, sys; print(json.dumps(shlex.split(sys.argv[1])))", shellCommand]);
    assert.equal(parsedCommand.status, 0, `manual command is not valid POSIX shell words: ${parsedCommand.stderr}`);
    const shellArgs = JSON.parse(parsedCommand.stdout);
    const argValue = (flag) => {
      const index = shellArgs.indexOf(flag);
      assert.ok(index >= 0 && index + 1 < shellArgs.length, `manual command has ${flag}`);
      return shellArgs[index + 1];
    };
    const backupArg = argValue("--restore-backup");
    const prefixArg = argValue("--prefix");
    const homeArg = argValue("--home");
    const restorePrefixArg = argValue("--restore-prefix");
    const restoreHomeArg = argValue("--restore-home");
    assert.equal(path.resolve(backupArg), path.resolve(backupDir), "manual command names the recorded backup");
    assert.equal(path.resolve(prefixArg), path.resolve(scene.prefix), "manual command names the current prefix");
    assert.equal(path.resolve(homeArg), path.resolve(scene.home), "manual command names the current home");
    assert.ok(!fs.existsSync(scene.installDir), "current program remains missing after manual recover");
    assert.ok(fs.existsSync(oldProgramPath), "old program remains preserved after manual recover");
    const ledgerBeforeRestore = fs.readFileSync(stateFile);
    const oldProgramBefore = fileSha256(path.join(oldProgramPath, "manifest.json"));

    const restored = run("bash", ["-c", shellCommand], {
      cwd: bExtract,
      env: { ...process.env, HOME: scene.homeRoot },
    });
    assert.equal(restored.status, ENGINE.EXIT_OK, `manual isolated restore command failed: ${combinedOutput(restored)}`);
    assert.ok(fs.existsSync(path.join(restorePrefixArg, "lib", "nexcab", "bin", "nexcab")), "isolated restored program exists");
    assert.ok(fs.existsSync(path.join(restoreHomeArg, "data", "nexcab.sqlite")), "isolated restored home exists");
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBeforeRestore), true, "original partial-switch ledger is unchanged");
    assert.equal(fileSha256(path.join(backupDir, "metadata.json")), backupMetaSha, "backup metadata unchanged");
    assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupDbSha, "backup database unchanged");
    assert.ok(fs.existsSync(oldProgramPath), "old program directory still preserved after restore");
    assert.equal(fileSha256(path.join(oldProgramPath, "manifest.json")), oldProgramBefore, "old program contents unchanged");
    assert.ok(!fs.existsSync(scene.installDir), "current program directory remains missing/untouched");
    assert.equal(fileSha256(path.join(oldProgramPath, "manifest.json")), oldProgramManifest, "old program manifest digest stable");
  } finally {
    killProcessGroup(child);
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});

test("prepared evidence gap kill then live-config change exits manual twice without touching config/staging/origin evidence", async () => {
  const scene = await setupScene("prepared-evidence-window", "0.1.0");
  let child = null;
  try {
    const transform = "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[1]).read_text())";
    const descriptorPath = path.join(scene.work, "prepared-evidence-descriptor.json");
    fs.writeFileSync(
      descriptorPath,
      JSON.stringify({
        upgrade: {
          from_versions: ["0.1.0"],
          schema: { from: 1, to: 1 },
          config: { transform, expect: { root_keys: ["daemon"] } },
        },
      }, null, 2) + "\n",
      { mode: 0o600 },
    );
    const bArchive = buildLinuxPackage(path.join(scene.work, "prepared-evidence-dist"), "0.1.0", descriptorPath);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateDir = path.join(scene.prefix, "lib", "nexcab-upgrade-state");
    const stateFile = path.join(stateDir, ".upgrade-state.json");
    const hookPath = path.join(scene.work, "kill-after-prepared-evidence.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalRename = fs.renameSync.bind(fs);
fs.renameSync = function (source, destination, ...rest) {
  const result = originalRename(source, destination, ...rest);
  if (String(destination) === process.env.WATCH_STATE) {
    try {
      const ledger = JSON.parse(fs.readFileSync(destination, "utf8"));
      const prepared = ledger.steps && ledger.steps.prepared;
      if (
        ledger.phase === "in-progress" &&
        prepared && prepared.intent_at && !prepared.result_at &&
        ledger.target && ledger.target.program_files &&
        ledger.artifacts && ledger.artifacts.config_origin_sha256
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
    child = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hookPath}`,
      WATCH_STATE: stateFile,
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `upgrade was not killed after prepared evidence was saved (code=${killed.code}, signal=${killed.signal})`);
    child = null;
    const killedLedger = readLedger(scene);
    assert.equal(killedLedger.phase, "in-progress");
    const prepared = killedLedger.steps && killedLedger.steps.prepared;
    assert.ok(prepared && prepared.intent_at && !prepared.result_at, "precondition: prepared evidence saved before result");
    assert.ok(killedLedger.target && killedLedger.target.program_files, "precondition: staged program digest evidence recorded");
    const originSha = killedLedger.artifacts.config_origin_sha256;
    const stageSha = killedLedger.artifacts.config_stage_sha256;
    assert.ok(originSha && stageSha, "precondition: config origin/stage digests recorded");
    const configStagePath = killedLedger.artifacts.config_stage;
    const configStageBytes = fs.readFileSync(configStagePath);
    const programStage = killedLedger.artifacts.program_stage;
    const programDigest = fileSha256(path.join(programStage, "bin", "nexcabd"));
    const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
    const liveDbSha = fileSha256(scene.dbPath);
    const backupMetaSha = fileSha256(path.join(killedLedger.backup_dir, "metadata.json"));

    fs.appendFileSync(scene.configPath, "\n# operator changed live config after prepared evidence\n");
    const changedConfigBytes = fs.readFileSync(scene.configPath);
    const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(first.status, ENGINE.EXIT_MANUAL, `prepared evidence gap with live config change must exit 4: ${combinedOutput(first)}`);
    assert.match(combinedOutput(first), /prepared staging evidence is invalid|live config changed|original config/i);
    const ledgerAfterFirst = readLedger(scene);
    assert.equal(ledgerAfterFirst.phase, "needs-manual");
    assert.ok(!ledgerAfterFirst.steps.prepared.result_at, "prepared result is not recorded on mismatch");
    assert.equal(ledgerAfterFirst.artifacts.config_origin_sha256, originSha, "frozen origin config digest unchanged");
    assert.equal(ledgerAfterFirst.artifacts.config_stage_sha256, stageSha, "staged config digest evidence unchanged");
    assert.equal(fs.readFileSync(scene.configPath).equals(changedConfigBytes), true, "changed live config preserved unchanged");
    assert.equal(fs.readFileSync(configStagePath).equals(configStageBytes), true, "staged config preserved unchanged");
    assert.equal(fileSha256(path.join(programStage, "bin", "nexcabd")), programDigest, "staged program preserved unchanged");
    assert.equal(fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"), installRecord, "installed program unchanged");
    assert.equal(fileSha256(scene.dbPath), liveDbSha, "live database unchanged");
    assert.equal(fileSha256(path.join(killedLedger.backup_dir, "metadata.json")), backupMetaSha, "backup metadata unchanged");
    assert.ok(!fs.existsSync(`${scene.installDir}.old-${killedLedger.opid}`), "no switch occurred");

    const ledgerBytes = fs.readFileSync(stateFile);
    const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(second.status, ENGINE.EXIT_MANUAL, `second re-entry must stay exit 4: ${combinedOutput(second)}`);
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, "needs-manual re-entry does not rewrite ledger");
    assert.equal(fs.readFileSync(scene.configPath).equals(changedConfigBytes), true, "changed live config still preserved");
    assert.equal(fs.readFileSync(configStagePath).equals(configStageBytes), true, "staged config still preserved");
    assert.equal(readLedger(scene).artifacts.config_origin_sha256, originSha, "origin digest still unchanged");
  } finally {
    killProcessGroup(child);
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});

test("interrupted migration intent or driver completion without recorded result always goes manual twice", async () => {
  const scenarios = [
    {
      label: "intent-before-driver",
      hook: `const fs = require("node:fs");
const original = fs.writeFileSync.bind(fs);
fs.writeFileSync = function (filePath, ...rest) {
  if (String(filePath).includes(".migrate-plan-")) process.kill(process.pid, "SIGKILL");
  return original(filePath, ...rest);
};
`,
      expectDriverLines: 0,
      stageSchema: 1,
    },
    {
      label: "driver-done-before-result",
      // Kill the upgrader after the real driver exits successfully, before validation or ledger publication.
      hook: `const cp = require("node:child_process");
const original = cp.spawnSync;
cp.spawnSync = function (command, args, ...rest) {
  const result = original(command, args, ...rest);
  if (args?.[0] === "migrate" && args[1] === "--db" && args[3] === "--plan" && result.status === 0) {
    process.kill(process.pid, "SIGKILL");
  }
  return result;
};
`,
      expectDriverLines: 1,
      stageSchema: 2,
    },
  ];
  for (const scenario of scenarios) {
    const scene = await setupScene(`migrate-kill-${scenario.label}`, "0.1.0");
    let child = null;
    try {
      const bArchive = buildSuccessorPackage(scene.work, `migrate-kill-${scenario.label}`, CRASH_SUCCESSOR_SPEC);
      const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
      const driverLog = path.join(scene.work, "driver.log");
      const hookPath = path.join(scene.work, "kill-migration-hook.js");
      fs.writeFileSync(hookPath, scenario.hook, { mode: 0o600 });
      child = spawnUpgradeChild(bExtract, bArchive, scene, {
        NODE_OPTIONS: `--require ${hookPath}`,
        NEXCAB_TEST_MIGRATE_LOG: driverLog,
      });
      child.stdout.resume();
      child.stderr.resume();
      const killed = await waitChildExit(child, 60000);
      assert.equal(killed.signal, "SIGKILL", `${scenario.label}: migration was not force-killed (code=${killed.code}, signal=${killed.signal})`);
      child = null;
      const killedLedger = readLedger(scene);
      assert.equal(killedLedger.phase, "in-progress", `${scenario.label}: killed before terminal state`);
      const migrated = killedLedger.steps && killedLedger.steps.migrated;
      assert.ok(migrated && migrated.intent_at, `${scenario.label}: migration intent recorded`);
      assert.ok(!migrated.result_at, `${scenario.label}: migration result not recorded`);
      assert.ok(!killedLedger.post_migration_db_sha256 && !killedLedger.post_migration_db_digest, `${scenario.label}: no migrated target digest recorded`);
      const dbStage = killedLedger.artifacts.db_stage;
      assert.ok(dbStage && fs.existsSync(dbStage), `${scenario.label}: staged copy exists`);
      assert.equal(ENGINE.dbInfo(dbStage).user_version, scenario.stageSchema, `${scenario.label}: staged schema before recovery`);
      const stageBytes = fs.readFileSync(dbStage);
      const stageSha = fileSha256(dbStage);
      const liveDbBytes = fs.readFileSync(scene.dbPath);
      const liveDbSha = fileSha256(scene.dbPath);
      assert.equal(ENGINE.dbInfo(scene.dbPath).user_version, 1, `${scenario.label}: live database remains schema v1`);
      const installRecord = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
      const backupDir = killedLedger.backup_dir;
      const backupMetaSha = fileSha256(path.join(backupDir, "metadata.json"));
      const backupDbSha = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));
      const oldProgramPath = `${scene.installDir}.old-${killedLedger.opid}`;
      assert.ok(!fs.existsSync(oldProgramPath), `${scenario.label}: no switch started`);
      const driverLinesBefore = fs.existsSync(driverLog)
        ? fs.readFileSync(driverLog, "utf8").split("\n").filter(Boolean).length
        : 0;
      assert.equal(driverLinesBefore, scenario.expectDriverLines, `${scenario.label}: precondition migration driver invocation count`);

      const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
      const first = runUpgradeTool(bExtract, recoverArgs(scene), scene, { NEXCAB_TEST_MIGRATE_LOG: driverLog });
      assert.equal(first.status, ENGINE.EXIT_MANUAL, `${scenario.label}: first recover must exit 4: ${combinedOutput(first)}`);
      assert.match(combinedOutput(first), /migration result is not recorded|does not re-run|manual recovery/i, `${scenario.label}: refusal reason`);
      const ledgerAfterFirst = readLedger(scene);
      assert.equal(ledgerAfterFirst.phase, "needs-manual", `${scenario.label}: needs-manual`);
      assert.ok(!ledgerAfterFirst.steps.migrated.result_at, `${scenario.label}: migrated result still not recorded`);
      assert.ok(!ledgerAfterFirst.post_migration_db_sha256 && !ledgerAfterFirst.post_migration_db_digest, `${scenario.label}: no target digest recorded by recovery`);
      assert.equal(fs.readFileSync(dbStage).equals(stageBytes), true, `${scenario.label}: staged copy bytes unchanged`);
      assert.equal(fileSha256(dbStage), stageSha, `${scenario.label}: staged copy digest unchanged`);
      assert.equal(fs.readFileSync(scene.dbPath).equals(liveDbBytes), true, `${scenario.label}: live database bytes unchanged`);
      assert.equal(fileSha256(scene.dbPath), liveDbSha, `${scenario.label}: live database digest unchanged`);
      assert.equal(fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8"), installRecord, `${scenario.label}: program unchanged`);
      assert.equal(fileSha256(path.join(backupDir, "metadata.json")), backupMetaSha, `${scenario.label}: backup metadata unchanged`);
      assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupDbSha, `${scenario.label}: backup db unchanged`);
      assert.ok(!fs.existsSync(oldProgramPath), `${scenario.label}: no switch occurred on first recover`);
      const driverLinesAfterFirst = fs.existsSync(driverLog)
        ? fs.readFileSync(driverLog, "utf8").split("\n").filter(Boolean).length
        : 0;
      assert.equal(driverLinesAfterFirst, scenario.expectDriverLines, `${scenario.label}: migration driver not re-run`);

      const ledgerBytes = fs.readFileSync(stateFile);
      const second = runUpgradeTool(bExtract, recoverArgs(scene), scene, { NEXCAB_TEST_MIGRATE_LOG: driverLog });
      assert.equal(second.status, ENGINE.EXIT_MANUAL, `${scenario.label}: second recover must stay exit 4: ${combinedOutput(second)}`);
      assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, `${scenario.label}: needs-manual re-entry does not rewrite ledger`);
      assert.equal(fs.readFileSync(dbStage).equals(stageBytes), true, `${scenario.label}: staged copy still unchanged after re-entry`);
      assert.equal(fileSha256(scene.dbPath), liveDbSha, `${scenario.label}: live database still unchanged after re-entry`);
      const driverLinesAfterSecond = fs.existsSync(driverLog)
        ? fs.readFileSync(driverLog, "utf8").split("\n").filter(Boolean).length
        : 0;
      assert.equal(driverLinesAfterSecond, scenario.expectDriverLines, `${scenario.label}: migration driver still not re-run after second recovery`);
    } finally {
      killProcessGroup(child);
      fs.rmSync(scene.work, { recursive: true, force: true });
    }
  }
});


test("manual recovery command safely shell-quotes paths with spaces and literal dollar signs", async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-shell-quote-"));
  let daemon = null;
  try {
    const homeRoot = path.join(work, "home root $dollar");
    const prefix = path.join(homeRoot, "prefix $p");
    const home = path.join(homeRoot, "home $h");
    const runtimeDir = fs.mkdtempSync(path.join(os.tmpdir(), "r-"));
    fs.mkdirSync(homeRoot, { recursive: true, mode: 0o700 });
    prepareRuntime(runtimeDir);
    const aArchive = buildLinuxPackage(path.join(work, "dist-a"), "0.1.0");
    const aExtract = extractArchive(aArchive, path.join(work, "extract-a"));
    const installed = install(aExtract, prefix, home, { HOME: homeRoot });
    assert.equal(installed.status, 0, `install into space/dollar path failed: ${installed.stderr}`);
    const gatewayPort = await freeGatewayPort();
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      path.join(home, "config.toml"),
      `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${gatewayPort}"\n`,
      { mode: 0o600 },
    );
    const installDir = path.join(prefix, "lib", "nexcab");
    daemon = startDaemon(installDir, home, runtimeDir);
    const status = await waitForStatus(installDir, runtimeDir);
    assert.equal(status.status, 0, `daemon in space/dollar path did not start: ${combinedOutput(status)}`);
    const invite = runInstalledCli(installDir, runtimeDir, ["invite", "--mode", "mutual", "--ttl", "600"]);
    assert.equal(invite.status, 0, `invite in space/dollar path failed: ${combinedOutput(invite)}`);
    const lockPath = path.join(home, "data", "nexcab.lock");
    await stopDaemon(daemon, lockPath);
    daemon = null;

    const backupDir = path.join(work, "backup dir $literal");
    const bArchive = buildSuccessorPackage(work, "shell-quote-successor", CRASH_SUCCESSOR_SPEC);
    const bExtract = extractArchive(bArchive, path.join(work, "extract-b"));
    const sceneLike = { prefix, home, homeRoot, installDir, work };
    const failed = runUpgrade(bExtract, bArchive, sceneLike, ["--backup-dir", backupDir]);
    assert.equal(failed.status, ENGINE.EXIT_MANUAL, `successor failure with space/dollar backup should exit 4: ${combinedOutput(failed)}`);
    const stateFile = path.join(prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const ledgerBytesBefore = fs.readFileSync(stateFile);
    const ledger = JSON.parse(ledgerBytesBefore.toString("utf8"));
    assert.equal(ledger.phase, "needs-manual");
    assert.equal(path.resolve(ledger.backup_dir), path.resolve(backupDir));
    const manualText = (ledger.failure && ledger.failure.manual_path) || "";
    const commandLine = manualText.split("\n").find((line) => line.includes("./upgrade.sh --restore-backup"));
    assert.ok(commandLine, `manual path has executable command: ${manualText}`);
    const shellCommand = commandLine.slice(commandLine.indexOf("./upgrade.sh"));
    assert.ok(shellCommand.includes("'"), "command uses POSIX single-quote quoting");
    const parsedCommand = run("python3", ["-c", "import json, shlex, sys; print(json.dumps(shlex.split(sys.argv[1])))", shellCommand]);
    assert.equal(parsedCommand.status, 0, `shell command parse failed: ${parsedCommand.stderr}`);
    const shellArgs = JSON.parse(parsedCommand.stdout);
    const argValue = (flag) => shellArgs[shellArgs.indexOf(flag) + 1];
    assert.equal(argValue("--restore-backup"), backupDir, "quoted backup path preserves spaces and literal dollar sign");
    assert.equal(argValue("--prefix"), prefix, "quoted prefix path preserves spaces and literal dollar sign");
    assert.equal(argValue("--home"), home, "quoted home path preserves spaces and literal dollar sign");
    assert.ok(argValue("--restore-prefix").startsWith(homeRoot), "suggested restore prefix uses the quoted HOME root");
    assert.ok(argValue("--restore-home").startsWith(homeRoot), "suggested restore home uses the quoted HOME root");
    const backupMetaSha = fileSha256(path.join(backupDir, "metadata.json"));
    const backupDbSha = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));

    const restored = run("bash", ["-c", shellCommand], {
      cwd: bExtract,
      env: { ...process.env, HOME: homeRoot },
    });
    assert.equal(restored.status, ENGINE.EXIT_OK, `manual command with spaces/dollar signs failed: ${combinedOutput(restored)}`);
    assert.ok(fs.existsSync(path.join(argValue("--restore-prefix"), "lib", "nexcab", "bin", "nexcab")), "restored isolated program exists");
    assert.ok(fs.existsSync(path.join(argValue("--restore-home"), "data", "nexcab.sqlite")), "restored isolated home exists");
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytesBefore), true, "needs-manual ledger unchanged by isolated restore");
    assert.equal(fileSha256(path.join(backupDir, "metadata.json")), backupMetaSha, "space/dollar backup metadata unchanged");
    assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupDbSha, "space/dollar backup db unchanged");
  } finally {
    if (daemon) {
      try {
        await stopDaemon(daemon, path.join(work, "home root $dollar", "home $h", "data", "nexcab.lock"));
      } catch {}
    }
    fs.rmSync(work, { recursive: true, force: true });
  }
});


test("declared migration without a recorded result refuses before rewriting partial staging", async () => {
  const scene = await setupScene("migration-declared-partial-prepare", "0.1.0");
  let child = null;
  try {
    const spec = {
      ...CRASH_SUCCESSOR_SPEC,
      transform: "import pathlib, sys\np = pathlib.Path(sys.argv[1])\np.write_text(p.read_text() + \"\\n# transformed-by-fixture\\n\")",
      expectRootKeys: ["daemon"],
    };
    const bArchive = buildSuccessorPackage(scene.work, "migration-declared-partial-prepare", spec);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const hookPath = path.join(scene.work, "kill-during-prepare.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalWrite = fs.writeFileSync.bind(fs);
fs.writeFileSync = function (filePath, ...rest) {
  const target = String(filePath);
  if (target.includes(".nexcab-upgrade-program-") && target.endsWith(".nexcab-install.env")) {
    process.kill(process.pid, "SIGKILL");
  }
  return originalWrite(filePath, ...rest);
};
`,
      { mode: 0o600 },
    );
    child = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hookPath}`,
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `upgrade was not killed during prepare (code=${killed.code}, signal=${killed.signal})`);
    child = null;

    const killedLedger = readLedger(scene);
    assert.equal(killedLedger.phase, "in-progress");
    assert.ok(!killedLedger.steps.migrated || !killedLedger.steps.migrated.intent_at, "precondition: no migration intent recorded");
    assert.ok(killedLedger.steps.prepared && killedLedger.steps.prepared.intent_at && !killedLedger.steps.prepared.result_at, "precondition: prepared intent without result");
    const programStage = killedLedger.artifacts && killedLedger.artifacts.program_stage;
    assert.ok(programStage && fs.existsSync(programStage), "precondition: partial staging exists");
    const configStage = killedLedger.artifacts.config_stage || path.join(scene.home, `.nexcab-upgrade-${killedLedger.opid}.toml`);
    assert.ok(!fs.existsSync(configStage), "precondition: config transform not reached before the kill");
    const transformPath = path.join(scene.prefix, "lib", "nexcab-upgrade-state", `.transform-${killedLedger.opid}.py`);
    assert.ok(!fs.existsSync(transformPath), "precondition: transform script not written before the kill");
    const backupDir = killedLedger.backup_dir;
    assert.ok(backupDir && fs.existsSync(backupDir), "precondition: backup exists");

    const snapshotTree = (root) => {
      const entries = {};
      const walk = (relative) => {
        const full = relative ? path.join(root, relative) : root;
        for (const dirent of fs.readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          const childRelative = relative ? `${relative}/${dirent.name}` : dirent.name;
          const childFull = path.join(root, childRelative);
          if (dirent.isDirectory()) {
            entries[`dir:${childRelative}`] = (fs.statSync(childFull).mode & 0o7777).toString(8);
            walk(childRelative);
          } else if (dirent.isFile()) {
            entries[`file:${childRelative}`] = `${(fs.statSync(childFull).mode & 0o7777).toString(8)}:${fileSha256(childFull)}`;
          }
        }
      };
      walk("");
      return entries;
    };
    const stageBefore = snapshotTree(programStage);
    const installBefore = snapshotTree(scene.installDir);
    const backupBefore = snapshotTree(backupDir);
    const dbBytes = fs.readFileSync(scene.dbPath);
    const configBytes = fs.readFileSync(scene.configPath);
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");

    const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(first.status, ENGINE.EXIT_MANUAL, `declared migration without result must exit 4: ${combinedOutput(first)}`);
    assert.match(combinedOutput(first), /declares a migration|migrated result is not recorded|does not re-run|manual recovery/i);
    const ledgerAfterFirst = readLedger(scene);
    assert.equal(ledgerAfterFirst.phase, "needs-manual");
    assert.ok(!ledgerAfterFirst.steps.migrated || !ledgerAfterFirst.steps.migrated.intent_at, "recovery did not start or record migration");
    assert.ok(!ledgerAfterFirst.steps.prepared.result_at, "recovery did not record a prepared result");
    assert.ok(!ledgerAfterFirst.post_migration_db_sha256 && !ledgerAfterFirst.post_migration_db_digest, "recovery did not record migration digests");
    assert.ok(!ledgerAfterFirst.artifacts.config_origin_sha256 && !ledgerAfterFirst.artifacts.config_stage_sha256, "recovery did not freeze config evidence");
    assert.ok(!fs.existsSync(configStage), "config transform was not run during recovery");
    assert.ok(!fs.existsSync(transformPath), "transform script was not written during recovery");
    assert.deepEqual(snapshotTree(programStage), stageBefore, "partial staged program tree, modes and digests unchanged");
    assert.deepEqual(snapshotTree(scene.installDir), installBefore, "installed program unchanged");
    assert.deepEqual(snapshotTree(backupDir), backupBefore, "backup tree, modes and digests unchanged");
    assert.equal(fs.readFileSync(scene.dbPath).equals(dbBytes), true, "live database bytes unchanged");
    assert.equal(fs.readFileSync(scene.configPath).equals(configBytes), true, "live config bytes unchanged");

    const ledgerBytes = fs.readFileSync(stateFile);
    const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(second.status, ENGINE.EXIT_MANUAL, `second recover must stay exit 4: ${combinedOutput(second)}`);
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, "needs-manual re-entry does not rewrite the ledger");
    assert.ok(!fs.existsSync(configStage) && !fs.existsSync(transformPath), "second recover did not run prepare or config transform");
    assert.deepEqual(snapshotTree(programStage), stageBefore, "partial staged program tree still unchanged after re-entry");
    assert.deepEqual(snapshotTree(scene.installDir), installBefore, "installed program still unchanged after re-entry");
    assert.deepEqual(snapshotTree(backupDir), backupBefore, "backup tree still unchanged after re-entry");
    assert.equal(fs.readFileSync(scene.dbPath).equals(dbBytes), true, "live database still unchanged after re-entry");
    assert.equal(fs.readFileSync(scene.configPath).equals(configBytes), true, "live config still unchanged after re-entry");
  } finally {
    killProcessGroup(child);
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("status never infers a migration executed or a switch completed and stays read-only", async () => {
  const snapshotStateDir = (stateDir) => {
    const entries = {};
    for (const name of fs.readdirSync(stateDir).sort()) {
      const full = path.join(stateDir, name);
      const stats = fs.statSync(full);
      entries[name] = stats.isFile()
        ? `${stats.mtimeMs}:${stats.mode & 0o7777}:${fileSha256(full)}`
        : `dir:${stats.mtimeMs}:${stats.mode & 0o7777}`;
    }
    return entries;
  };
  const removeLockFiles = (stateDir) => {
    fs.rmSync(path.join(stateDir, ENGINE.UPGRADE_LOCK), { force: true });
  };
  const runStatusJson = (bExtract, scene) => {
    const result = runUpgradeTool(
      bExtract,
      ["--status", "--prefix", scene.prefix, "--home", scene.home, "--json"],
      scene,
    );
    return { result, report: parseUpgradeJson(result.stdout) };
  };

  // Breakpoint A: same-schema migration intent recorded, driver never started.
  const migrationScene = await setupScene("status-migration-unverified", "0.1.0");
  let child = null;
  try {
    const spec = {
      version: "0.2.0",
      fromVersions: ["0.1.0"],
      schemaFrom: 1,
      schemaTo: 1,
      plan: [],
    };
    const bArchive = buildSuccessorPackage(migrationScene.work, "status-migration-unverified", spec);
    const bExtract = extractArchive(bArchive, path.join(migrationScene.work, "extract-b"));
    const hookPath = path.join(migrationScene.work, "kill-before-driver.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalWrite = fs.writeFileSync.bind(fs);
fs.writeFileSync = function (filePath, ...rest) {
  if (String(filePath).includes(".migrate-plan-")) process.kill(process.pid, "SIGKILL");
  return originalWrite(filePath, ...rest);
};
`,
      { mode: 0o600 },
    );
    child = spawnUpgradeChild(bExtract, bArchive, migrationScene, {
      NODE_OPTIONS: `--require ${hookPath}`,
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `migration run was not killed before driver start (code=${killed.code}, signal=${killed.signal})`);
    child = null;
    const ledger = readLedger(migrationScene);
    assert.equal(ledger.phase, "in-progress");
    assert.ok(ledger.steps.migrated && ledger.steps.migrated.intent_at && !ledger.steps.migrated.result_at, "precondition: migrated intent without result");
    assert.ok(!ledger.post_migration_db_sha256 && !ledger.post_migration_db_digest, "precondition: no migrated target digest");
    const dbStage = ledger.artifacts.db_stage;
    assert.ok(dbStage && fs.existsSync(dbStage), "precondition: staged database exists");
    assert.equal(ENGINE.dbInfo(dbStage).user_version, ledger.target.schema_to, "precondition: same-schema staging matches target schema structurally");
    const stateDir = path.join(migrationScene.prefix, "lib", "nexcab-upgrade-state");
    const stateFile = path.join(stateDir, ".upgrade-state.json");
    removeLockFiles(stateDir);
    const stateBefore = snapshotStateDir(stateDir);
    const ledgerBytes = fs.readFileSync(stateFile);
    const { result, report } = runStatusJson(bExtract, migrationScene);
    assert.equal(result.status, ENGINE.EXIT_OK, `status on migration intent failed: ${combinedOutput(result)}`);
    assert.ok(report && report.ledger && report.ledger.steps, "status report has step states");
    const migratedState = report.ledger.steps.migrated;
    assert.notEqual(migratedState, "executed-unrecorded", "status must not infer the driver ran from matching staging structure");
    assert.notEqual(migratedState, "completed", "status must not report the migration completed without a result");
    assert.equal(migratedState, "result-unverified", "status reports intent with unverified result");
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, "status did not modify the ledger");
    assert.deepEqual(snapshotStateDir(stateDir), stateBefore, "status wrote no state or lock file");
    assert.ok(!fs.existsSync(path.join(stateDir, ENGINE.UPGRADE_LOCK)), "status did not create the upgrade lock file");
  } finally {
    killProcessGroup(child);
    fs.rmSync(migrationScene.work, { recursive: true, force: true });
  }

  // Breakpoint B: switch intent recorded before the first rename; old program manifest stays in place.
  const switchScene = await setupScene("status-switch-unverified", "0.1.0");
  child = null;
  try {
    const bArchive = buildLinuxPackage(path.join(switchScene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(switchScene.work, "extract-b"));
    const stateDir = path.join(switchScene.prefix, "lib", "nexcab-upgrade-state");
    const stateFile = path.join(stateDir, ".upgrade-state.json");
    const hookPath = path.join(switchScene.work, "kill-after-switch-intent.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalRename = fs.renameSync.bind(fs);
fs.renameSync = function (source, destination, ...rest) {
  const result = originalRename(source, destination, ...rest);
  if (String(destination) === process.env.WATCH_STATE) {
    try {
      const ledger = JSON.parse(fs.readFileSync(destination, "utf8"));
      const switched = ledger.steps && ledger.steps.switched;
      if (
        ledger.phase === "in-progress" &&
        switched && switched.intent_at && !switched.result_at &&
        !ledger.commit_point_at && Number(ledger.switch_progress || 0) === 0 &&
        fs.existsSync(process.env.WATCH_OLD_MANIFEST)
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
    child = spawnUpgradeChild(bExtract, bArchive, switchScene, {
      NODE_OPTIONS: `--require ${hookPath}`,
      WATCH_STATE: stateFile,
      WATCH_OLD_MANIFEST: path.join(switchScene.installDir, "manifest.json"),
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `upgrade was not killed after switch intent (code=${killed.code}, signal=${killed.signal})`);
    child = null;
    const ledger = readLedger(switchScene);
    assert.equal(ledger.phase, "in-progress");
    assert.ok(ledger.steps.switched && ledger.steps.switched.intent_at && !ledger.steps.switched.result_at, "precondition: switched intent without result");
    assert.ok(!ledger.commit_point_at && Number(ledger.switch_progress || 0) === 0, "precondition: no switch checkpoint or commit point");
    assert.ok(fs.existsSync(path.join(switchScene.installDir, "manifest.json")), "precondition: old program manifest remains in place");
    assert.ok(!fs.existsSync(`${switchScene.installDir}.old-${ledger.opid}`), "precondition: program was not renamed");
    removeLockFiles(stateDir);
    const stateBefore = snapshotStateDir(stateDir);
    const ledgerBytes = fs.readFileSync(stateFile);
    const { result, report } = runStatusJson(bExtract, switchScene);
    assert.equal(result.status, ENGINE.EXIT_OK, `status on switch intent failed: ${combinedOutput(result)}`);
    assert.ok(report && report.ledger && report.ledger.steps, "status report has step states");
    const switchedState = report.ledger.steps.switched;
    assert.notEqual(switchedState, "completed", "status must not report switched completed while the old program manifest is still in place");
    assert.notEqual(switchedState, "executed-unrecorded", "status must not infer switch execution");
    assert.equal(switchedState, "result-unverified", "status reports switch intent with unverified result");
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, "status did not modify the ledger");
    assert.deepEqual(snapshotStateDir(stateDir), stateBefore, "status wrote no state or lock file");
    assert.ok(!fs.existsSync(path.join(stateDir, ENGINE.UPGRADE_LOCK)), "status did not create the upgrade lock file");
    assert.ok(fs.existsSync(path.join(switchScene.installDir, "manifest.json")), "status left the old program untouched");
  } finally {
    killProcessGroup(child);
    fs.rmSync(switchScene.work, { recursive: true, force: true });
  }
});


test("interrupted switch at progress 3 blocks service and direct daemon startup from creating an empty database", async () => {
  const scene = await setupScene("switch-guard-startup", "0.1.0");
  let child = null;
  try {
    const bArchive = buildSuccessorPackage(scene.work, "switch-guard-startup", CRASH_SUCCESSOR_SPEC);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const hookPath = path.join(scene.work, "kill-at-progress-3.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalRename = fs.renameSync.bind(fs);
fs.renameSync = function (source, destination, ...rest) {
  const result = originalRename(source, destination, ...rest);
  if (String(destination) === process.env.WATCH_STATE) {
    try {
      const ledger = JSON.parse(fs.readFileSync(destination, "utf8"));
      if (
        ledger.phase === "in-progress" &&
        ledger.switch_progress === 3 &&
        ledger.steps && ledger.steps.switched && ledger.steps.switched.intent_at && !ledger.steps.switched.result_at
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
    child = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hookPath}`,
      WATCH_STATE: stateFile,
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `upgrade was not killed at progress 3 (code=${killed.code}, signal=${killed.signal})`);
    child = null;
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "in-progress");
    assert.equal(ledger.switch_progress, 3, "precondition: live database moved aside before publication");
    const oldProgramPath = `${scene.installDir}.old-${ledger.opid}`;
    const preDb = ledger.artifacts && ledger.artifacts.pre_db;
    assert.ok(fs.existsSync(oldProgramPath), "precondition: old program preserved aside");
    assert.ok(preDb && fs.existsSync(preDb), "precondition: pre-cutover database preserved at pre_db");
    assert.ok(fs.existsSync(path.join(scene.installDir, "manifest.json")), "precondition: new program published");
    assert.ok(!fs.existsSync(scene.dbPath), "precondition: live database path is missing");
    assert.ok(!ledger.commit_point_at, "precondition: no commit point");
    const guardPath = path.join(scene.home, "data", ".nexcab-upgrade-incomplete");
    assert.ok(fs.existsSync(guardPath), "persistent upgrade guard exists after the interrupted switch");
    const preDbBytes = fs.readFileSync(preDb);
    const preDbSha = fileSha256(preDb);
    const oldProgramManifest = fileSha256(path.join(oldProgramPath, "manifest.json"));
    const newProgramManifest = fileSha256(path.join(scene.installDir, "manifest.json"));
    const backupDir = ledger.backup_dir;
    const backupMetaSha = fileSha256(path.join(backupDir, "metadata.json"));
    const backupDbSha = fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite"));
    const configBytes = fs.readFileSync(scene.configPath);
    const serviceScript = path.join(scene.installDir, "service", "nexcab-service.sh");
    const serviceEnv = {
      ...process.env,
      HOME: scene.homeRoot,
      XDG_CONFIG_HOME: path.join(scene.work, "config-home"),
      XDG_RUNTIME_DIR: scene.runtimeDir,
    };
    for (const action of ["start", "enable"]) {
      const refused = run("bash", [serviceScript, action], { env: serviceEnv });
      assert.notEqual(refused.status, 0, `service ${action} must refuse while the upgrade guard exists`);
      assert.match(refused.stderr, /upgrade or switch is incomplete|guard marker|unfinished upgrade/i);
      assert.ok(!fs.existsSync(scene.dbPath), `service ${action} did not create an empty database`);
    }

    const direct = run(path.join(scene.installDir, "bin", "nexcabd"), ["--home", scene.home], {
      env: { ...process.env, XDG_RUNTIME_DIR: scene.runtimeDir },
      timeout: 15000,
    });
    assert.notEqual(direct.status, 0, "direct daemon startup must fail closed while the upgrade guard exists");
    assert.match(direct.stderr, /upgrade or switch is incomplete|guard marker/i);
    assert.ok(!fs.existsSync(scene.dbPath), "direct daemon startup did not create an empty database");
    assert.equal(fileSha256(preDb), preDbSha, "pre_db bytes and digest unchanged");
    assert.equal(fs.readFileSync(preDb).equals(preDbBytes), true, "pre_db content unchanged");
    assert.equal(fileSha256(path.join(oldProgramPath, "manifest.json")), oldProgramManifest, "old program unchanged");
    assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), newProgramManifest, "published new program unchanged");
    assert.equal(fileSha256(path.join(backupDir, "metadata.json")), backupMetaSha, "backup metadata unchanged");
    assert.equal(fileSha256(path.join(backupDir, "home", "data", "nexcab.sqlite")), backupDbSha, "backup database unchanged");
    assert.equal(fs.readFileSync(scene.configPath).equals(configBytes), true, "live config unchanged");
    assert.ok(fs.existsSync(guardPath), "guard marker preserved after refused startups");
  } finally {
    killProcessGroup(child);
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});


test("same-format prepared intent with partial staging goes manual twice without rewriting staging", async () => {
  const scene = await setupScene("replacement-partial-prepare", "0.1.0");
  let child = null;
  try {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const hookPath = path.join(scene.work, "kill-replacement-prepare.js");
    fs.writeFileSync(
      hookPath,
      `const fs = require("node:fs");
const originalWrite = fs.writeFileSync.bind(fs);
fs.writeFileSync = function (filePath, ...rest) {
  const target = String(filePath);
  if (target.includes(".nexcab-upgrade-program-") && target.endsWith(".nexcab-install.env")) {
    process.kill(process.pid, "SIGKILL");
  }
  return originalWrite(filePath, ...rest);
};
`,
      { mode: 0o600 },
    );
    child = spawnUpgradeChild(bExtract, bArchive, scene, {
      NODE_OPTIONS: `--require ${hookPath}`,
    });
    child.stdout.resume();
    child.stderr.resume();
    const killed = await waitChildExit(child, 60000);
    assert.equal(killed.signal, "SIGKILL", `replacement upgrade was not killed during prepare (code=${killed.code}, signal=${killed.signal})`);
    child = null;
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "in-progress");
    const prepared = ledger.steps && ledger.steps.prepared;
    assert.ok(prepared && prepared.intent_at && !prepared.result_at, "precondition: prepared intent without result");
    assert.ok(!ledger.target.program_files, "precondition: no complete staged program digest evidence");
    assert.ok(!(ledger.steps.migrated && ledger.steps.migrated.result_at), "precondition: replacement has no migration result");
    const programStage = ledger.artifacts && ledger.artifacts.program_stage;
    assert.ok(programStage && fs.existsSync(programStage), "precondition: partial staging tree exists");
    const snapshotTree = (root) => {
      const entries = {};
      const walk = (relative) => {
        const full = relative ? path.join(root, relative) : root;
        for (const dirent of fs.readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          const childRelative = relative ? `${relative}/${dirent.name}` : dirent.name;
          const childFull = path.join(root, childRelative);
          if (dirent.isDirectory()) {
            entries[`dir:${childRelative}`] = (fs.statSync(childFull).mode & 0o7777).toString(8);
            walk(childRelative);
          } else if (dirent.isFile()) {
            entries[`file:${childRelative}`] = `${(fs.statSync(childFull).mode & 0o7777).toString(8)}:${fileSha256(childFull)}`;
          }
        }
      };
      walk("");
      return entries;
    };
    const backupDir = ledger.backup_dir;
    const stageBefore = snapshotTree(programStage);
    const installBefore = snapshotTree(scene.installDir);
    const backupBefore = snapshotTree(backupDir);
    const dbBytes = fs.readFileSync(scene.dbPath);
    const configBytes = fs.readFileSync(scene.configPath);
    const guardPath = path.join(scene.home, "data", ".nexcab-upgrade-incomplete");
    assert.ok(!fs.existsSync(guardPath), "precondition: no switch guard before the switch");

    const first = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(first.status, ENGINE.EXIT_MANUAL, `prepared intent without evidence must exit 4: ${combinedOutput(first)}`);
    assert.match(combinedOutput(first), /prepared step was interrupted|without complete verifiable|manual recovery/i);
    const ledgerAfterFirst = readLedger(scene);
    assert.equal(ledgerAfterFirst.phase, "needs-manual");
    assert.ok(!ledgerAfterFirst.steps.prepared.result_at, "recovery did not record a prepared result");
    assert.ok(!ledgerAfterFirst.target.program_files, "recovery did not fabricate staged evidence");
    assert.deepEqual(snapshotTree(programStage), stageBefore, "partial staging tree, modes and digests unchanged");
    assert.deepEqual(snapshotTree(scene.installDir), installBefore, "installed program unchanged");
    assert.deepEqual(snapshotTree(backupDir), backupBefore, "backup tree unchanged");
    assert.equal(fs.readFileSync(scene.dbPath).equals(dbBytes), true, "live database bytes unchanged");
    assert.equal(fs.readFileSync(scene.configPath).equals(configBytes), true, "live config bytes unchanged");
    assert.ok(!fs.existsSync(guardPath), "prepared refusal did not create a switch guard");
    assert.ok(!fs.existsSync(`${scene.installDir}.old-${ledger.opid}`), "no switch started");

    const ledgerBytes = fs.readFileSync(stateFile);
    const second = runUpgradeTool(bExtract, recoverArgs(scene), scene);
    assert.equal(second.status, ENGINE.EXIT_MANUAL, `second recover must stay exit 4: ${combinedOutput(second)}`);
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBytes), true, "needs-manual re-entry does not rewrite the ledger");
    assert.deepEqual(snapshotTree(programStage), stageBefore, "partial staging tree still unchanged after re-entry");
    assert.deepEqual(snapshotTree(scene.installDir), installBefore, "installed program still unchanged after re-entry");
    assert.deepEqual(snapshotTree(backupDir), backupBefore, "backup tree still unchanged after re-entry");
    assert.equal(fs.readFileSync(scene.dbPath).equals(dbBytes), true, "live database still unchanged after re-entry");
    assert.equal(fs.readFileSync(scene.configPath).equals(configBytes), true, "live config still unchanged after re-entry");
  } finally {
    killProcessGroup(child);
    fs.rmSync(scene.work, { recursive: true, force: true });
  }
});
