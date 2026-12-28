"use strict";

// lock-service-gateway domain tests for the NexCab upgrade tool. Run through scripts/test-upgrade.js.

const { spawn, spawnSync } = require("node:child_process");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const {
  REPO_ROOT,
  ENGINE,
  OPS,
  fileSha256,
  run,
  makeTempDir,
  buildLinuxPackage,
  extractArchive,
  freeGatewayPort,
  install,
  runUpgrade,
  readLedger,
  waitFor,
  combinedOutput,
  runUpgradeTool,
  recoverArgs,
  killProcessGroup,
  waitChildExit,
  readFileIfExists,
  withScene,
  makeSystemctlStub,
  writeOwnedUnit,
  serviceTestContext,
  holdInstanceLock,
  killHolder,
  makeVerifyFixture,
  STUB_CLI_READY,
  STUB_DAEMON_EARLY_EXIT,
  STUB_CLI_NEVER_READY,
  makeTransientVerifyFixture,
  makeTransientPreflight,
  cleanupVerifyRuntime,
  listenEphemeral,
  closeServer,
  listenOn,
  closedPort,
  makeSystemdVerifyFixture,
  runSystemdVerify,
  stubDaemonListenPython,
} = require("../upgrade-test-fixture.js");

const { stopTransientDaemon, processExited } = require("../upgrade_service.js");


test("stopUserService confirms only stop rc 0, a not-running unit and a free lock", async () => {
  const base = makeTempDir("stop-service");
  const realPath = process.env.PATH;

  // Case 1: the stop command fails -> never confirmed, whatever the unit says.
  {
    const dir = path.join(base, "stop-fail");
    const stub = makeSystemctlStub(dir, { stop: 3 });
    const ctx = serviceTestContext(dir);
    process.env.PATH = `${stub.binDir}:${realPath}`;
    try {
      const result = OPS.__test.stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /exited 3/);
    } finally {
      process.env.PATH = realPath;
    }
    assert.match(stub.readLog(), /stop nexcab\.service/);
  }

  // Case 2: stop succeeds but the unit stays active -> not confirmed within
  // the bounded wait.
  {
    const dir = path.join(base, "still-active");
    const stub = makeSystemctlStub(dir, { stop: 0, active: "active" });
    const ctx = serviceTestContext(dir);
    process.env.PATH = `${stub.binDir}:${realPath}`;
    try {
      const result = OPS.__test.stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /is-active: active/);
    } finally {
      process.env.PATH = realPath;
    }
    assert.match(stub.readLog(), /stop nexcab\.service/);
  }

  // Case 3: stop succeeds and the unit is inactive, but a foreign holder
  // keeps the instance lock held -> not confirmed (the lock is the
  // authoritative signal of a live writer).
  {
    const dir = path.join(base, "lock-held");
    const stub = makeSystemctlStub(dir, { stop: 0, active: "inactive" });
    const ctx = serviceTestContext(dir);
    const holder = holdInstanceLock(ctx.lockPath);
    process.env.PATH = `${stub.binDir}:${realPath}`;
    try {
      await waitFor(() => ENGINE.probeInstanceLock(ctx.lockPath) === "held", 15000, "the test lock holder did not take the lock");
      const result = OPS.__test.stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /instance lock: held/);
    } finally {
      process.env.PATH = realPath;
      killHolder(holder);
    }
  }

  // Case 4: an "unavailable" lock probe (flock not observable) is never a
  // confirmation, even when the unit reports inactive.
  {
    const dir = path.join(base, "lock-unavailable");
    const stub = makeSystemctlStub(dir, { stop: 0, active: "inactive" });
    const ctx = serviceTestContext(dir);
    fs.writeFileSync(ctx.lockPath, "", { mode: 0o600, flag: "wx" });
    // Minimal PATH: only the stub systemctl. `sh`/`flock` are unresolvable,
    // so probeInstanceLock reports "unavailable" (hasCommand degrades to false).
    process.env.PATH = stub.binDir;
    try {
      const result = OPS.__test.stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /instance lock: unavailable/);
    } finally {
      process.env.PATH = realPath;
    }
  }
});


test("stopTransientDaemon confirms child exit and a free lock; processExited probes live processes", async () => {
  const base = makeTempDir("stop-transient");
  const hardKill = (child) => {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    try {
      child.kill("SIGKILL");
    } catch {
      // already gone
    }
  };

  // Case 1: a TERM-ignoring Node child is escalated to SIGKILL and confirmed
  // once it is observably gone and the lock is free. The finally block kills
  // it again on any assertion failure so no orphan survives the test.
  {
    const ctx = { lockPath: path.join(base, "c1.lock") };
    const child = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000);"], { stdio: "ignore" });
    try {
      const result = stopTransientDaemon(child, ctx, 3000);
      assert.equal(result.confirmed, true, `expected a confirmed stop, got: ${JSON.stringify(result)}`);
      assert.equal(processExited(child), true);
    } finally {
      hardKill(child);
    }
  }

  // Case 2: the child exits, but a foreign holder keeps the instance lock
  // held -> the stop is NOT confirmed (a live writer is not excluded).
  {
    const ctx = { lockPath: path.join(base, "c2.lock") };
    const holder = holdInstanceLock(ctx.lockPath);
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000);"], { stdio: "ignore" });
    try {
      await waitFor(() => ENGINE.probeInstanceLock(ctx.lockPath) === "held", 15000, "the test lock holder did not take the lock");
      const result = stopTransientDaemon(child, ctx, 1500);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /process exited: yes/);
      assert.match(result.detail || "", /instance lock: held/);
    } finally {
      hardKill(child);
      killHolder(holder);
    }
  }

  // Case 3: processExited answers for a live child (false) and for a killed
  // child (true; an unreaped zombie counts as exited via its /proc state).
  {
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000);"], { stdio: "ignore" });
    try {
      assert.equal(processExited(child), false, "a live child is not exited");
      child.kill("SIGKILL");
      await waitFor(() => processExited(child), 5000, "the killed child was not observed as exited");
    } finally {
      hardKill(child);
    }
  }
});


test("systemd verification failure never rolls back while the stop is unconfirmed", async () => {
  // End-to-end wiring on a real installed scene: the fabricated preflight
  // marks the service as systemd-managed and active (the wasActive path),
  // the stubbed systemctl fails the post-switch start, and a foreign flock
  // holder keeps the instance lock held so the stop can NEVER be confirmed.
  // The live database digest equals the recorded baseline -- the exact state
  // the old code misread as "no new writes" and rolled back under a live
  // process. The tool must instead keep the scene: exit 4, needs-manual, no
  // rollback, no old-service start. (The bounded stop wait runs with the
  // production STOP_TIMEOUT_MS budget; verifyUpgrade does not expose a
  // timeout switch.)
  await withScene("sysd-unconfirmed", "0.1.0", async (scene) => {
    const work = path.join(scene.work, "sysd");
    fs.mkdirSync(work, { recursive: true });
    const stub = makeSystemctlStub(work, { stop: 0, start: 1, active: "inactive" });
    const oldDbPath = path.join(scene.home, "data", ".nexcab-upgrade-test-sysd-unconfirmed.pre.sqlite");
    fs.writeFileSync(oldDbPath, Buffer.from("fixture-OLD-database"), { mode: 0o600 });
    const backupDir = path.join(work, "backup");
    fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
    const stateDir = path.join(work, "state");
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const baseline = fileSha256(scene.dbPath);
    const unitPath = writeOwnedUnit(path.join(work, "config", "systemd", "user", "nexcab.service"), scene.installDir, scene.home);
    const ctx = {
      options: { service: true },
      prefix: scene.prefix,
      home: scene.home,
      programDir: scene.installDir,
      unitPath,
      dbPath: scene.dbPath,
      dataDir: path.join(scene.home, "data"),
      lockPath: scene.lockPath,
      stateDir,
      stateFile: path.join(stateDir, ".upgrade-state.json"),
    };
    const ledger = {
      opid: "test-sysd-unconfirmed",
      tool: ENGINE.TOOL,
      phase: "in-progress",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      prefix: scene.prefix,
      home: scene.home,
      program_dir: scene.installDir,
      source: {},
      target: {},
      service: { managed_by_systemd: true, active: "active" },
      backup_dir: backupDir,
      artifacts: { pre_db: oldDbPath },
      steps: {},
      service_policy: true,
      post_verified_db_sha256: null,
      failure: null,
      switch_progress: 4,
    };
    const preflight = {
      upgradeDeclaration: null,
      service: { managed_by_systemd: true, active: "active" },
      targetVersion: "0.1.0",
      nodeId: scene.before.nodeId,
      config: { daemon: { gateway: "127.0.0.1:0" } },
    };
    const holder = holdInstanceLock(scene.lockPath);
    const realPath = process.env.PATH;
    let thrown = null;
    try {
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "held", 15000, "the test lock holder did not take the lock");
      process.env.PATH = `${stub.binDir}:${realPath}`;
      OPS.__test.verifyUpgrade(ctx, ledger, preflight);
    } catch (error) {
      thrown = error;
    } finally {
      process.env.PATH = realPath;
      killHolder(holder);
    }
    assert.ok(thrown instanceof ENGINE.UpgradeError, `verifyUpgrade must fail, got: ${thrown}`);
    assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `unconfirmed stop must exit 4, got ${thrown.exitClass}: ${thrown.message}`);
    assert.match(thrown.message, /stop unconfirmed/);
    assert.match(thrown.message, /instance lock: held/);
    assert.equal(ledger.phase, "needs-manual");
    assert.ok(ledger.failure && ledger.failure.manual_path, "the manual recovery path is recorded");
    // No rollback under a live writer: the new database, the program and the
    // backup are preserved; the old database was NOT restored.
    assert.equal(fileSha256(scene.dbPath), baseline, "the live database was not touched");
    assert.ok(fs.existsSync(oldDbPath), "the staged old database was not restored");
    const record = fs.readFileSync(path.join(scene.installDir, ".nexcab-install.env"), "utf8");
    assert.match(record, /NEXCAB_VERSION='0\.1\.0'/, "the program was not rolled back");
    assert.ok(fs.existsSync(backupDir), "the backup is kept");
    // Exactly one start call (the failed post-switch attempt): the old
    // service was never started after the failure.
    const starts = stub.readLog().split("\n").filter((line) => /start nexcab\.service/.test(line));
    assert.equal(starts.length, 1, `the old service must not be started after the failure; log:\n${stub.readLog()}`);
    // The scene's instance stays under the test holder's control (the tool
    // did not take or release it).
    await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "the instance lock did not release after the holder died");
  });
});


test("systemd verification failure after a confirmed stop keeps manual state and never starts the old service", async () => {
  const base = makeTempDir("sysd-confirmed");
  const stub = makeSystemctlStub(path.join(base, "run"), { stop: 0, start: 1, active: "inactive" });
  const f = makeVerifyFixture("sysd-confirmed-run");
  const liveDigest = fileSha256(f.dbPath);
  const preflight = {
    upgradeDeclaration: null,
    service: { managed_by_systemd: true, active: "active" },
    targetVersion: "0.1.0",
    nodeId: "test-node",
    config: { daemon: { gateway: "127.0.0.1:0" } },
  };
  const realPath = process.env.PATH;
  let thrown = null;
  try {
    process.env.PATH = `${stub.binDir}:${realPath}`;
    OPS.__test.verifyUpgrade(f.ctx, f.ledger, preflight);
  } catch (error) {
    thrown = error;
  } finally {
    process.env.PATH = realPath;
  }
  assert.ok(thrown instanceof ENGINE.UpgradeError, `verifyUpgrade must fail, got: ${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `confirmed stop must go to manual recovery, got ${thrown.exitClass}: ${thrown.message}`);
  assert.match(thrown.message, /confirmed stopped/i);
  assert.equal(f.ledger.phase, "needs-manual");
  assert.equal(fileSha256(f.dbPath), liveDigest, "the new database is preserved (no rollback)");
  assert.ok(fs.existsSync(f.oldDbPath), "the old database copy is preserved for explicit cleanup");
  const starts = stub.readLog().split("\n").filter((line) => /start nexcab\.service/.test(line));
  assert.equal(starts.length, 1, `only the post-switch start attempt is expected; log:\n${stub.readLog()}`);
  assert.ok(fs.existsSync(f.backupDir), "the backup is kept");
});


test("a daemon that exits during the readiness wait fails promptly (no full-timeout wait)", () => {
  const f = makeTransientVerifyFixture("transient-early-exit", {
    daemonScript: STUB_DAEMON_EARLY_EXIT,
    cliScript: STUB_CLI_NEVER_READY,
  });
  const preflight = makeTransientPreflight();
  let thrown = null;
  const startedAt = Date.now();
  try {
    OPS.__test.verifyUpgrade(f.ctx, f.ledger, preflight);
  } catch (error) {
    thrown = error;
  } finally {
    cleanupVerifyRuntime(f.ledger);
  }
  const elapsed = Date.now() - startedAt;
  assert.ok(thrown instanceof ENGINE.UpgradeError, `verifyUpgrade must fail, got: ${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL);
  // The readiness timeout is 30s; the early exit must abort the wait far
  // before it. The old code relied on the child "exit" event flag, which
  // the event loop (blocked by the synchronous wait) could never set, and
  // therefore waited out the full timeout.
  assert.equal(ENGINE.READY_TIMEOUT_MS, 30000, "the readiness timeout under test is 30s");
  assert.ok(
    elapsed < ENGINE.READY_TIMEOUT_MS / 3,
    `the readiness wait must abort promptly on daemon exit, took ${elapsed}ms (READY_TIMEOUT_MS is ${ENGINE.READY_TIMEOUT_MS}ms)`,
  );
  // The synchronous liveness probe observed the early exit and classified it.
  assert.match(thrown.message, /the daemon exited before becoming ready/);
  assert.match(thrown.message, /did not become ready/);
  // The failure is recorded on the ledger (in memory and on disk) with the
  // manual recovery path, consistent with failVerification.
  assert.equal(f.ledger.phase, "needs-manual");
  assert.ok(f.ledger.failure && f.ledger.failure.at, "the failure timestamp is recorded");
  assert.equal(f.ledger.failure.step, "verified");
  assert.ok(f.ledger.failure.manual_path && f.ledger.failure.manual_path.includes(f.backupDir));
  const saved = JSON.parse(fs.readFileSync(f.ctx.stateFile, "utf8"));
  assert.equal(saved.phase, "needs-manual");
  assert.ok(saved.failure && saved.failure.manual_path, "the saved ledger records the manual recovery path");
});


test("systemd verification path checks status identity/schema, service list and gateway listen", async () => {
  const { server, port } = await listenEphemeral();
  try {
    const f = makeSystemdVerifyFixture("sysd-verify-ok", {
      statusFields: {
        software_version: "0.1.0",
        node_id: "fixture-node-id",
        schema_version: "1",
      },
      gateway: `127.0.0.1:${port}`,
    });
    const { thrown, result } = runSystemdVerify(f);
    assert.ok(!thrown, `systemd verification should succeed: ${thrown && thrown.message}`);
    assert.equal(result, undefined);
    assert.equal(f.ledger.steps.verified && f.ledger.steps.verified.outcome, "ok");
    assert.ok(f.ledger.post_verified_db_sha256, "verified database baseline recorded");
    assert.match(f.stub.readLog(), /start nexcab\.service/);
  } finally {
    await closeServer(server);
  }

  const failureCases = [
    {
      label: "service list unreachable",
      fixture: () =>
        makeSystemdVerifyFixture("sysd-verify-list", {
          statusFields: { software_version: "0.1.0", node_id: "fixture-node-id", schema_version: "1" },
          serviceListStatus: 1,
        }),
      expect: /service list is not reachable/,
    },
    {
      label: "gateway not listening",
      fixture: async () =>
        makeSystemdVerifyFixture("sysd-verify-gateway", {
          statusFields: { software_version: "0.1.0", node_id: "fixture-node-id", schema_version: "1" },
          gateway: `127.0.0.1:${await closedPort()}`,
        }),
      expect: /gateway port .* is not listening/,
    },
    {
      label: "missing node id",
      fixture: () =>
        makeSystemdVerifyFixture("sysd-verify-node", {
          statusFields: { software_version: "0.1.0", schema_version: "1" },
        }),
      expect: /did not report a node id/,
    },
    {
      label: "missing schema version",
      fixture: () =>
        makeSystemdVerifyFixture("sysd-verify-schema", {
          statusFields: { software_version: "0.1.0", node_id: "fixture-node-id" },
        }),
      expect: /did not report a schema version/,
    },
    {
      label: "identity mismatch",
      fixture: () =>
        makeSystemdVerifyFixture("sysd-verify-identity", {
          statusFields: { software_version: "0.1.0", node_id: "other-node-id", schema_version: "1" },
        }),
      expect: /does not match the pre-upgrade identity/,
    },
  ];
  for (const item of failureCases) {
    const f = await item.fixture();
    const { thrown, result } = runSystemdVerify(f);
    assert.ok(thrown instanceof ENGINE.UpgradeError, `${item.label}: expected an UpgradeError, got result=${result} thrown=${thrown}`);
    assert.match(thrown.message, item.expect, `${item.label}: unexpected message: ${thrown.message}`);
    assert.equal(f.ledger.phase, "needs-manual", `${item.label}: failure must keep the scene stopped for manual recovery`);
    assert.ok(f.ledger.failure && f.ledger.failure.manual_path, `${item.label}: manual recovery path recorded`);
    assert.match(f.stub.readLog(), /stop nexcab\.service/, `${item.label}: stop attempted before evidence decision`);
  }
});


test("shared upgrade lock: stale takeover, non-terminal ledger guard, rotation and cross-tool concurrency", async () => {
  await withScene("lock-and-ledger-guards", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateDir = path.join(scene.prefix, "lib", "nexcab-upgrade-state");
    const stateFile = path.join(stateDir, ".upgrade-state.json");
    const lockPath = path.join(stateDir, ".upgrade-lock");
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    // An existing lock file without a kernel holder is reusable.
    fs.writeFileSync(lockPath, "", { mode: 0o600 });
    let result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_OK, `stale lock takeover failed: ${combinedOutput(result)}`);
    assert.ok(fs.existsSync(lockPath), "the lock file is not unlinked on release");

    // An unfinished/needs-manual ledger is never overwritten by a new
    // operation, and its bytes stay identical.
    const completedBytes = fs.readFileSync(stateFile, "utf8");
    const blockedLedger = JSON.parse(completedBytes);
    blockedLedger.phase = "needs-manual";
    blockedLedger.failure = { at: new Date().toISOString(), reason: "fixture manual", manual_path: "manual" };
    const blockedText = `${JSON.stringify(blockedLedger, null, 2)}\n`;
    fs.writeFileSync(stateFile, blockedText, { mode: 0o600 });
    const dbBefore = fileSha256(scene.dbPath);
    result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `needs-manual ledger guard must exit 4: ${combinedOutput(result)}`);
    assert.equal(fs.readFileSync(stateFile, "utf8"), blockedText, "blocked ledger bytes unchanged");
    assert.equal(fileSha256(scene.dbPath), dbBefore, "blocked ledger guard did not change the database");

    for (const script of ["install.sh", "uninstall.sh"]) {
      const blocked = run("bash", [path.join(bExtract, script), "--prefix", scene.prefix, "--home", scene.home, "--no-service"], {
        env: { ...process.env, HOME: scene.homeRoot },
      });
      assert.notEqual(blocked.status, 0);
      assert.match(combinedOutput(blocked), /unfinished upgrade/);
      assert.equal(fs.readFileSync(stateFile, "utf8"), blockedText);
      assert.ok(fs.existsSync(scene.installDir));
    }

    // Restore the completed ledger and start a new operation: the terminal
    // ledger is rotated to history without losing its bytes.
    fs.writeFileSync(stateFile, completedBytes, { mode: 0o600 });
    const oldOpid = JSON.parse(completedBytes).opid;
    result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_OK, `terminal-ledger rotation upgrade failed: ${combinedOutput(result)}`);
    const historyDir = path.join(stateDir, "history");
    const historyFiles = fs.existsSync(historyDir) ? fs.readdirSync(historyDir) : [];
    assert.ok(historyFiles.length >= 1, "terminal ledger archived into history");
    const archived = historyFiles
      .map((name) => JSON.parse(fs.readFileSync(path.join(historyDir, name), "utf8")))
      .find((entry) => entry.opid === oldOpid);
    assert.ok(archived && archived.phase === "completed", "archived ledger keeps the old completed operation");
    const latestLedger = readLedger(scene);
    assert.notEqual(latestLedger.opid, oldOpid);
    const backupDir = latestLedger.backup_dir;

    // Cross-tool mutual exclusion while a bash-compatible flock holder owns
    // <prefix>/lib/nexcab-upgrade-state/.upgrade-lock.
    const programBefore = fileSha256(path.join(scene.installDir, "bin", "nexcabd"));
    const dbDigestBefore = fileSha256(scene.dbPath);
    const snapshotTree = (root) => {
      const entries = {};
      const walk = (relative) => {
        const full = relative ? path.join(root, relative) : root;
        for (const dirent of fs.readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          const child = relative ? `${relative}/${dirent.name}` : dirent.name;
          const childFull = path.join(root, child);
          if (dirent.isDirectory()) {
            entries[`dir:${child}`] = "dir";
            walk(child);
          } else if (dirent.isFile()) {
            const stats = fs.statSync(childFull);
            entries[`file:${child}`] = `${(stats.mode & 0o7777).toString(8)}:${fileSha256(childFull)}`;
          }
        }
      };
      walk("");
      return entries;
    };
    const stateDirBefore = snapshotTree(stateDir);
    const programBeforeTree = snapshotTree(scene.installDir);
    const ledgerBefore = fs.readFileSync(stateFile, "utf8");
    const holder = spawn("flock", ["-xn", lockPath, "-c", "sleep 30"], { stdio: "ignore", detached: true });
    try {
      await waitFor(() => spawnSync("flock", ["-xn", lockPath, "true"]).status !== 0, 15000, "the bash-compatible lock holder did not take the lock");
      result = runUpgrade(bExtract, bArchive, scene);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `upgrade vs lock: ${combinedOutput(result)}`);
      const installed = run("bash", [path.join(bExtract, "install.sh"), "--prefix", scene.prefix, "--home", scene.home, "--no-service"], {
        env: { ...process.env, HOME: scene.homeRoot },
      });
      assert.notEqual(installed.status, 0, "install must be rejected while the upgrade lock is held");
      assert.match(combinedOutput(installed), /in progress|upgrade lock|flock/i);
      assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "install changed the program while locked");
      const uninstall = run("bash", [path.join(bExtract, "uninstall.sh"), "--prefix", scene.prefix, "--home", scene.home], {
        env: { ...process.env, HOME: scene.homeRoot },
      });
      assert.notEqual(uninstall.status, 0, "uninstall must be rejected while the upgrade lock is held");
      assert.match(combinedOutput(uninstall), /in progress|upgrade lock|flock/i);
      assert.ok(fs.existsSync(path.join(scene.installDir, "bin", "nexcabd")), "uninstall removed the program while locked");
      // Terminal (completed) --recover is a read-only no-op that does not
      // acquire or write the upgrade lock, even while another process holds
      // it. It must return 0 without modifying the ledger/state/DB/program.
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assert.equal(recover.status, ENGINE.EXIT_OK, `completed read-only recover must exit 0 despite held lock: ${combinedOutput(recover)}`);
      assert.match(combinedOutput(recover), /read-only|no-op/i, "completed recover reports read-only no-op");
      assert.deepEqual(snapshotTree(stateDir), stateDirBefore, "read-only completed recover wrote no state or lock file");
      assert.equal(fs.readFileSync(stateFile, "utf8"), ledgerBefore, "read-only completed recover did not modify the ledger");
      assert.deepEqual(snapshotTree(scene.installDir), programBeforeTree, "read-only completed recover did not modify the program");
      assert.equal(fileSha256(scene.dbPath), dbDigestBefore, "read-only completed recover did not modify the database");
      const restore = runUpgradeTool(
        bExtract,
        [
          "--restore-backup", backupDir,
          "--prefix", scene.prefix,
          "--home", scene.home,
          "--restore-prefix", path.join(scene.homeRoot, "lock-restore-prefix"),
          "--restore-home", path.join(scene.homeRoot, "lock-restore-home"),
          "--json",
        ],
        scene,
      );
      assert.equal(restore.status, ENGINE.EXIT_REJECTED, `restore vs lock: ${combinedOutput(restore)}`);
      assert.ok(
        !fs.existsSync(path.join(scene.homeRoot, "lock-restore-prefix")) &&
          !fs.existsSync(path.join(scene.homeRoot, "lock-restore-home")),
        "restore rejected by the held lock did not create new-root targets",
      );
      assert.equal(fileSha256(scene.dbPath), dbDigestBefore, "locked concurrency did not change the database");
    } finally {
      killHolder(holder);
    }
    await waitFor(() => spawnSync("flock", ["-xn", lockPath, "true"]).status === 0, 15000, "the lock was not released after the holder died");
  });
});


test("active managed service holding the instance lock is allowed into the stop path; gateway preflight uses the configured address", async () => {
  await withScene("active-service-lock", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const workDir = makeTempDir("active-service-lock-bpkg");
    const bpkg = ENGINE.extractVerifiedPackage(bArchive, workDir);
    const realHomeEnv = process.env.HOME;
    let ctx;
    try {
      process.env.HOME = scene.homeRoot;
      ctx = OPS.__test.resolveContext({ prefix: scene.prefix, home: scene.home, service: false, json: true });
    } finally {
      process.env.HOME = realHomeEnv;
    }
    const originalConfig = fs.readFileSync(ctx.configPath);

    // Preflight rejects an occupied gateway on an explicit IPv4 address,
    // IPv6 loopback and the default 5080 (never skipped).
    const checkRejected = (expected) => {
      assert.throws(
        () => OPS.__test.preflightChecks(ctx, bpkg, "preflight-gateway-test"),
        (error) => {
          assert.ok(error instanceof ENGINE.UpgradeError);
          assert.equal(error.exitClass, ENGINE.EXIT_REJECTED);
          assert.match(error.message, expected);
          return true;
        },
      );
    };
    const v4 = await listenOn("127.0.0.1", 0);
    try {
      fs.writeFileSync(ctx.configPath, `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${v4.port}"\n`);
      checkRejected(/gateway port/);
    } finally {
      await closeServer(v4.server);
    }
    let v6 = null;
    try {
      v6 = await listenOn("::1", 0);
    } catch {
      v6 = null;
    }
    if (v6) {
      try {
        fs.writeFileSync(ctx.configPath, `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "[::1]:${v6.port}"\n`);
        checkRejected(/gateway port/);
      } finally {
        await closeServer(v6.server);
      }
    }
    let defaultListener = null;
    try {
      defaultListener = await listenOn("127.0.0.1", 5080);
    } catch {
      defaultListener = null;
    }
    try {
      fs.writeFileSync(ctx.configPath, `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\n`);
      checkRejected(/gateway port 5080/);
    } finally {
      if (defaultListener) await closeServer(defaultListener.server);
      fs.writeFileSync(ctx.configPath, originalConfig);
    }

    // Only the managed-service phase has a unit; gateway checks must not query the host manager.
    writeOwnedUnit(ctx.unitPath, scene.installDir, scene.home);
    // A real flock holder with the active managed unit's MainPID is allowed.
    const holderDir = path.join(scene.work, "active-holder");
    fs.mkdirSync(holderDir, { recursive: true });
    const pidFile = path.join(holderDir, "daemon.pid");
    const stateFile = path.join(holderDir, "active");
    fs.writeFileSync(stateFile, "active\n");
    const holderScript = `import fcntl, os, sys, time
handle = open(sys.argv[1], "a+")
fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
open(sys.argv[2], "w").write(str(os.getpid()))
time.sleep(60)
`;
    const holder = spawn("python3", ["-c", holderScript, scene.lockPath, pidFile], { stdio: "ignore" });
    let sleepHolder = null;
    try {
      await waitFor(() => fs.existsSync(pidFile) && ENGINE.probeInstanceLock(scene.lockPath) === "held", 15000, "active holder did not take the lock");
      const holderPid = Number.parseInt(fs.readFileSync(pidFile, "utf8").trim(), 10);
      const makeActiveStub = (dir, mainPid, killOnStop) => {
        fs.mkdirSync(dir, { recursive: true });
        const binDir = path.join(dir, "bin");
        fs.mkdirSync(binDir, { recursive: true });
        const logPath = path.join(dir, "calls.log");
        const script = [
          "#!/bin/sh",
          `echo "$*" >> ${JSON.stringify(logPath)}`,
          'case "$*" in',
          `  *"show -p MainPID --value nexcab.service") echo ${mainPid}; exit 0 ;;`,
          `  *"is-active nexcab.service") cat ${JSON.stringify(stateFile)}; exit 0 ;;`,
          '  *"is-enabled nexcab.service") echo disabled; exit 1 ;;',
          '  *"is-system-running") exit 0 ;;',
          '  *"show-environment") exit 1 ;;',
          `  *"stop nexcab.service") ${killOnStop ? `kill ${holderPid} 2>/dev/null; echo inactive > ${JSON.stringify(stateFile)};` : ""} exit 0 ;;`,
          '  *"start nexcab.service") exit 1 ;;',
          "esac",
          "exit 0",
          "",
        ].join("\n");
        fs.writeFileSync(path.join(binDir, "systemctl"), script, { mode: 0o755 });
        return binDir;
      };
      const realPath = process.env.PATH;
      const matchStubDir = makeActiveStub(path.join(scene.work, "stub-match"), holderPid, true);
      const mismatched = spawn("sleep", ["30"], { stdio: "ignore" });
      sleepHolder = mismatched;
      const mismatchStubDir = makeActiveStub(path.join(scene.work, "stub-mismatch"), mismatched.pid, false);
      try {
        process.env.PATH = `${mismatchStubDir}:${realPath}`;
        assert.throws(
          () => OPS.__test.preflightChecks(ctx, bpkg, "preflight-mismatch"),
          (error) => {
            assert.ok(error instanceof ENGINE.UpgradeError && error.exitClass === ENGINE.EXIT_REJECTED);
            assert.match(error.message, /instance lock/);
            return true;
          },
        );
        process.env.PATH = `${matchStubDir}:${realPath}`;
        // Matching MainPID: preflight accepts the active service's lock owner.
        const preflight = OPS.__test.preflightChecks(ctx, bpkg, "preflight-match");
        assert.equal(preflight.service.active, "active");
        assert.ok(
          preflight.checks.find((c) => c.name === "instance-lock" && c.status === "ok"),
          "active managed service lock holder is accepted",
        );
      } finally {
        process.env.PATH = realPath;
      }
      // Full upgrade with --no-service through the active-service stop path:
      // preflight accepts, systemctl stop runs (killing the holder), the
      // instance lock becomes free and the transient verification completes.
      const upgrade = runUpgrade(bExtract, bArchive, scene, [], {
        PATH: `${matchStubDir}:${realPath}`,
      });
      assert.equal(upgrade.status, ENGINE.EXIT_OK, `active-service upgrade failed: ${combinedOutput(upgrade)}`);
      assert.equal(readLedger(scene).phase, "completed");
      assert.match(readFileIfExists(path.join(scene.work, "stub-match", "calls.log")), /stop nexcab\.service/);
    } finally {
      killHolder(holder);
      if (sleepHolder) killHolder(sleepHolder);
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });
});


test("gateway verification supports default 5080, IPv6, explicit addresses and rejects unrelated listeners", async () => {
  const statusFields = { software_version: "0.1.0", node_id: "fixture-node-id", schema_version: "1" };
  const defaultGw = OPS.__test.parseGatewayAddress({});
  assert.equal(defaultGw.host, "127.0.0.1");
  assert.equal(defaultGw.port, 5080, "default gateway port must not be skipped");
  assert.equal(OPS.__test.parseGatewayAddress({ daemon: { gateway: "[::1]:5099" } }).probeHost, "::1");
  const wildcard = OPS.__test.parseGatewayAddress({ daemon: { gateway: "0.0.0.0:5099" } });
  assert.equal(wildcard.host, "0.0.0.0");
  assert.equal(wildcard.probeHost, "127.0.0.1");
  assert.equal(OPS.__test.parseGatewayAddress({ daemon: { gateway: "localhost:5080" } }).ok, false);

  const runSuccessWithListener = async ({ host, port, gateway, config }) => {
    const f = makeSystemdVerifyFixture(`gw-${host.replace(/[^a-z0-9]/gi, "")}-${port}`, {
      statusFields,
      gateway: gateway || `${host}:${port}`,
      config,
      mainPid: process.pid,
    });
    const { thrown } = runSystemdVerify(f);
    assert.ok(!thrown, `gateway verification should succeed for ${gateway || "default"}: ${thrown && thrown.message}`);
  };

  // Explicit IPv4 address.
  {
    const { server, port } = await listenOn("127.0.0.1", 0);
    try {
      await runSuccessWithListener({ host: "127.0.0.1", port });
    } finally {
      await closeServer(server);
    }
  }
  // IPv6 loopback [::1]:port (skipped only when the host lacks IPv6).
  let v6;
  try {
    v6 = await listenOn("::1", 0);
  } catch {
    v6 = null;
  }
  if (v6) {
    try {
      await runSuccessWithListener({ host: "::1", port: v6.port, gateway: `[::1]:${v6.port}` });
    } finally {
      await closeServer(v6.server);
    }
  }
  // Explicit wildcard maps the connect probe to loopback.
  {
    const { server, port } = await listenOn("127.0.0.1", 0);
    try {
      await runSuccessWithListener({ host: "0.0.0.0", port, gateway: `0.0.0.0:${port}` });
    } finally {
      await closeServer(server);
    }
  }
  // Default 5080: occupied by our listener succeeds; after closing it the
  // missing default listener fails verification (not skipped).
  let defaultServer = null;
  try {
    defaultServer = await listenOn("127.0.0.1", 5080);
  } catch (error) {
    defaultServer = null;
  }
  if (defaultServer) {
    try {
      await runSuccessWithListener({
        host: "127.0.0.1",
        port: 5080,
        config: { daemon: { port: 0 } },
      });
    } finally {
      await closeServer(defaultServer.server);
    }
    const f = makeSystemdVerifyFixture("gw-default-missing", {
      statusFields,
      config: { daemon: { port: 0 } },
      mainPid: process.pid,
    });
    const { thrown } = runSystemdVerify(f);
    assert.ok(thrown instanceof ENGINE.UpgradeError, "missing default 5080 listener must fail verification");
    assert.match(thrown.message, /gateway port 5080|gateway port .* not listening/);
  }
  // Unrelated listener on the configured port: the listener PID does not
  // belong to the started daemon pid -> rejected.
  {
    const { server, port } = await listenOn("127.0.0.1", 0);
    const unrelated = spawn("sleep", ["30"], { stdio: "ignore" });
    try {
      const f = makeSystemdVerifyFixture("gw-unrelated", {
        statusFields,
        gateway: `127.0.0.1:${port}`,
        mainPid: unrelated.pid,
      });
      const { thrown } = runSystemdVerify(f);
      assert.ok(thrown instanceof ENGINE.UpgradeError, "unrelated listener must not pass verification");
      assert.match(thrown.message, /unrelated process|not listening/);
    } finally {
      unrelated.kill("SIGKILL");
      await closeServer(server);
    }
  }
});


test("shared lock inherited fd: concurrent Node contenders and kernel stale-lock release", async () => {
  const work = makeTempDir("lock-contenders");
  const lockPath = path.join(work, "contend.lock");
  const runner = `
const fs = require("node:fs");
const E = require(${JSON.stringify(path.join(REPO_ROOT, "scripts", "upgrade.js"))});
const [lockPath, readyFile, goFile] = process.argv.slice(1);
fs.writeFileSync(readyFile, "ready");
const waitArray = new Int32Array(new SharedArrayBuffer(4));
while (!fs.existsSync(goFile)) Atomics.wait(waitArray, 0, 0, 5);
try {
  const holder = E.acquireFlock(lockPath, { busyExitClass: 2 });
  process.stdout.write("ACQUIRED\\n");
  Atomics.wait(waitArray, 0, 0, 2500);
  E.releaseFlock(holder);
  process.stdout.write("RELEASED\\n");
  process.exit(0);
} catch (error) {
  process.stdout.write("REJECTED:" + error.exitClass + "\\n");
  process.exit(0);
}
`;
  const goFile = path.join(work, "go");
  const children = Array.from({ length: 6 }, (_, index) => {
    const readyFile = path.join(work, `ready-${index}`);
    const child = spawn(
      process.execPath,
      ["-e", runner, lockPath, readyFile, goFile],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    child.stdout.resume();
    let output = "";
    child.stdout.on("data", (chunk) => { output += chunk; });
    child.stderr.resume();
    return { child, readyFile, getOutput: () => output };
  });
  try {
    await waitFor(() => children.every((item) => fs.existsSync(item.readyFile)), 20000, "contenders did not become ready");
    fs.writeFileSync(goFile, "go");
    const results = await Promise.all(
      children.map((item) => new Promise((resolve) => {
        item.child.once("exit", (code) => resolve({ code, output: item.getOutput() }));
      })),
    );
    const acquired = results.filter((item) => item.output.includes("ACQUIRED"));
    const rejected = results.filter((item) => item.output.includes("REJECTED"));
    assert.equal(acquired.length, 1, `exactly one contender must enter the critical section: ${JSON.stringify(results)}`);
    assert.equal(rejected.length, 5, `the other contenders must be rejected: ${JSON.stringify(results)}`);
    assert.ok(acquired[0].output.includes("RELEASED"), "the winner was not observed to release the lock");
  } finally {
    for (const { child } of children) if (child.exitCode === null) child.kill("SIGKILL");
  }

  // A killed holder releases the kernel flock without changing the inode.
  const staleLock = path.join(work, "stale.lock");
  fs.writeFileSync(staleLock, "", { mode: 0o600 });
  const inode = fs.statSync(staleLock).ino;
  const staleHolder = spawn("flock", ["-xn", staleLock, "-c", "sleep 30"], { stdio: "ignore", detached: true });
  try {
    await waitFor(() => spawnSync("flock", ["-xn", staleLock, "true"]).status !== 0, 15000, "stale holder did not take the lock");
    killHolder(staleHolder);
    await waitFor(() => spawnSync("flock", ["-xn", staleLock, "true"]).status === 0, 15000, "kernel did not release the dead holder's lock");
    const holder = ENGINE.acquireFlock(staleLock, { busyExitClass: 2 });
    ENGINE.releaseFlock(holder);
    assert.equal(fs.statSync(staleLock).ino, inode, "the lock file is never unlinked/recreated");
  } finally {
    killHolder(staleHolder);
  }
});


test("upgrade, install and uninstall hold the shared lock and home mutex across their critical sections", async () => {
  await withScene("cross-tool-critical", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const stateDir = path.join(scene.prefix, "lib", "nexcab-upgrade-state");
    const upgradeLock = path.join(stateDir, ".upgrade-lock");
    const homeLock = scene.lockPath;
    assert.ok(fs.existsSync(homeLock), "the scene home instance lock exists after the daemon ran");
    const installScript = path.join(bExtract, "install.sh");
    const uninstallScript = path.join(bExtract, "uninstall.sh");
    const lockIsFree = (lock) => spawnSync("flock", ["-xn", lock, "true"]).status === 0;

    // Slow `cp` wrapper: pause during the installer staging copy while the
    // installer already holds the shared upgrade lock and home instance lock.
    const realCp = run("sh", ["-c", "command -v cp"]).stdout.trim();
    const cpDir = path.join(scene.work, "slow-cp");
    fs.mkdirSync(cpDir, { recursive: true });
    const cpReady = path.join(cpDir, "ready");
    const cpPaused = path.join(cpDir, "paused");
    const cpRelease = path.join(cpDir, "release");
    fs.writeFileSync(
      path.join(cpDir, "cp"),
      `#!/bin/sh
if [ ! -e ${JSON.stringify(cpPaused)} ]; then
  for a in "$@"; do
    case "$a" in
      */.nexcab-stage.*)
        : > ${JSON.stringify(cpPaused)}
        : > ${JSON.stringify(cpReady)}
        i=0
        while [ ! -e ${JSON.stringify(cpRelease)} ] && [ "$i" -lt 1200 ]; do
          sleep 0.05
          i=$((i + 1))
        done
        break
        ;;
    esac
  done
fi
exec ${JSON.stringify(realCp)} "$@"
`,
      { mode: 0o755 },
    );
    const installEnv = {
      ...process.env,
      HOME: scene.homeRoot,
      PATH: `${cpDir}:${process.env.PATH}`,
    };
    let installChild = spawn(
      "bash",
      [installScript, "--prefix", scene.prefix, "--home", scene.home, "--no-service"],
      { env: installEnv, stdio: ["ignore", "pipe", "pipe"] },
    );
    let installError = "";
    installChild.stderr.on("data", (chunk) => { installError += chunk; });
    installChild.stdout.resume();
    try {
      await waitFor(() => fs.existsSync(cpReady), 30000, "installer did not reach its critical section");
      assert.equal(lockIsFree(upgradeLock), false, "installer holds the shared upgrade lock");
      assert.equal(lockIsFree(homeLock), false, "installer holds the home instance write mutex");
      let blocked = runUpgrade(bExtract, bArchive, scene);
      assert.equal(blocked.status, ENGINE.EXIT_REJECTED, `upgrade vs active install: ${combinedOutput(blocked)}`);
      assert.match(combinedOutput(blocked), /in progress|lock/i);
      blocked = run("bash", [uninstallScript, "--prefix", scene.prefix, "--home", scene.home], { env: installEnv });
      assert.notEqual(blocked.status, 0, "uninstall must be rejected while install holds the locks");
      assert.match(combinedOutput(blocked), /in progress|lock/i);
      assert.ok(fs.existsSync(path.join(scene.installDir, "bin", "nexcabd")), "uninstall did not delete programs during the install critical section");
      blocked = run("bash", [installScript, "--prefix", scene.prefix, "--home", scene.home, "--no-service"], { env: installEnv });
      assert.notEqual(blocked.status, 0, "a second installer must be rejected while the first holds the locks");
      assert.match(combinedOutput(blocked), /in progress|lock/i);
    } finally {
      // Release the paused staging copy only after the lock assertions ran so
      // the first installer cannot finish and release its locks mid-test.
      fs.writeFileSync(cpRelease, "release\n");
      await waitChildExit(installChild, 60000).catch(() => {});
      killProcessGroup(installChild);
    }
    assert.equal(installChild.exitCode, 0, `installer failed: ${installError}`);
    await waitFor(() => lockIsFree(upgradeLock) && lockIsFree(homeLock), 15000, "install locks were not released");
    assert.ok(fs.existsSync(path.join(scene.installDir, "bin", "nexcabd")), "program installed");

    // Slow `rm` wrapper: pause the uninstaller before deleting the program
    // directory while it holds both locks.
    const realRm = run("sh", ["-c", "command -v rm"]).stdout.trim();
    const rmDir = path.join(scene.work, "slow-rm");
    fs.mkdirSync(rmDir, { recursive: true });
    const rmReady = path.join(rmDir, "ready");
    const rmPaused = path.join(rmDir, "paused");
    const rmRelease = path.join(rmDir, "release");
    fs.writeFileSync(
      path.join(rmDir, "rm"),
      `#!/bin/sh
if [ ! -e ${JSON.stringify(rmPaused)} ]; then
  case "$*" in
    *"-rf -- ${scene.installDir}")
      : > ${JSON.stringify(rmPaused)}
      : > ${JSON.stringify(rmReady)}
      i=0
      while [ ! -e ${JSON.stringify(rmRelease)} ] && [ "$i" -lt 1200 ]; do
        sleep 0.05
        i=$((i + 1))
      done
      ;;
  esac
fi
exec ${JSON.stringify(realRm)} "$@"
`,
      { mode: 0o755 },
    );
    const uninstallEnv = {
      ...process.env,
      HOME: scene.homeRoot,
      PATH: `${rmDir}:${process.env.PATH}`,
    };
    const uninstallChild = spawn(
      "bash",
      [uninstallScript, "--prefix", scene.prefix, "--home", scene.home],
      { env: uninstallEnv, stdio: ["ignore", "pipe", "pipe"] },
    );
    let uninstallError = "";
    uninstallChild.stderr.on("data", (chunk) => { uninstallError += chunk; });
    uninstallChild.stdout.resume();
    try {
      await waitFor(() => fs.existsSync(rmReady), 30000, "uninstaller did not reach its critical section");
      assert.equal(lockIsFree(upgradeLock), false, "uninstaller holds the shared upgrade lock");
      assert.equal(lockIsFree(homeLock), false, "uninstaller holds the home instance write mutex");
      let blocked = runUpgrade(bExtract, bArchive, scene);
      assert.equal(blocked.status, ENGINE.EXIT_REJECTED, `upgrade vs active uninstall: ${combinedOutput(blocked)}`);
      assert.match(combinedOutput(blocked), /in progress|lock/i);
      blocked = run("bash", [installScript, "--prefix", scene.prefix, "--home", scene.home, "--no-service"], { env: uninstallEnv });
      assert.notEqual(blocked.status, 0, "install must be rejected while uninstall holds the locks");
      assert.match(combinedOutput(blocked), /in progress|lock/i);
    } finally {
      fs.writeFileSync(rmRelease, "release\n");
      await waitChildExit(uninstallChild, 60000).catch(() => {});
      killProcessGroup(uninstallChild);
    }
    assert.equal(uninstallChild.exitCode, 0, `uninstall failed: ${uninstallError}`);
    await waitFor(() => lockIsFree(upgradeLock) && lockIsFree(homeLock), 15000, "uninstall locks were not released");
    assert.ok(!fs.existsSync(scene.installDir), "uninstall removed the program after its critical section");
    assert.ok(fs.existsSync(scene.configPath), "uninstall preserved the home");
  });
});


test("active managed service holding the instance lock and listening on configured ports upgrades; foreign post-stop occupancy rejects", async () => {
  await withScene("active-listening-service", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const workDir = makeTempDir("active-listening-bpkg");
    const bpkg = ENGINE.extractVerifiedPackage(bArchive, workDir);
    const realHomeEnv = process.env.HOME;
    let ctx;
    try {
      process.env.HOME = scene.homeRoot;
      ctx = OPS.__test.resolveContext({ prefix: scene.prefix, home: scene.home, service: false, json: true });
    } finally {
      process.env.HOME = realHomeEnv;
    }
    writeOwnedUnit(ctx.unitPath, scene.installDir, scene.home);
    const originalConfig = fs.readFileSync(ctx.configPath);
    const holderScript = `import fcntl, json, os, socket, sys, time
lock, pid_file, ready_file, ports = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
socks = []
for port in ports:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", int(port)))
    sock.listen(8)
    socks.append(sock)
handle = open(lock, "a+")
fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
open(pid_file, "w").write(str(os.getpid()))
open(ready_file, "w").write("ready")
time.sleep(120)
`;
    const startHolder = async (dir, ports) => {
      fs.mkdirSync(dir, { recursive: true });
      const pidFile = path.join(dir, "holder.pid");
      const readyFile = path.join(dir, "ready");
      const stateFile = path.join(dir, "active");
      fs.writeFileSync(stateFile, "active\n");
      const holder = spawn("python3", ["-c", holderScript, scene.lockPath, pidFile, readyFile, JSON.stringify(ports)], { stdio: "ignore" });
      try {
        await waitFor(() => fs.existsSync(readyFile) && ENGINE.probeInstanceLock(scene.lockPath) === "held",
          15000, "active holder did not acquire the lock/bind ports");
      } catch (error) {
        killHolder(holder);
        throw error;
      }
      const pid = Number.parseInt(fs.readFileSync(pidFile, "utf8").trim(), 10);
      const makeStub = (stubDir, { killOnStop = true, stopRc = 0 } = {}) => {
        fs.mkdirSync(path.join(stubDir, "bin"), { recursive: true });
        const logPath = path.join(stubDir, "calls.log");
        const script = [
          "#!/bin/sh",
          `echo "$*" >> ${JSON.stringify(logPath)}`,
          'case "$*" in',
          `  *"show -p MainPID --value nexcab.service") echo ${pid}; exit 0 ;;`,
          `  *"is-active nexcab.service") cat ${JSON.stringify(stateFile)}; exit 0 ;;`,
          '  *"is-enabled nexcab.service") echo disabled; exit 1 ;;',
          '  *"is-system-running") exit 0 ;;',
          '  *"show-environment") exit 1 ;;',
          `  *"stop nexcab.service") ${killOnStop ? `kill ${pid} 2>/dev/null; echo inactive > ${JSON.stringify(stateFile)};` : ""} exit ${stopRc} ;;`,
          '  *"start nexcab.service") exit 1 ;;',
          "esac",
          "exit 0",
          "",
        ].join("\n");
        fs.writeFileSync(path.join(stubDir, "bin", "systemctl"), script, { mode: 0o755 });
        return path.join(stubDir, "bin");
      };
      return { holder, pid, makeStub };
    };
    const waitFree = async (items) => {
      for (const item of items) killHolder(item.holder);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "holder lock did not release");
    };

    const realPath = process.env.PATH;
    const holders = [];
    try {
      // Active managed service holds the instance lock AND listens on the
      // default node/gateway ports 5022/5080: preflight defers port checks,
      // stops the service, confirms lock release, re-checks ports, upgrades.
      fs.writeFileSync(
        ctx.configPath,
        '[daemon]\nport = 5022\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:5080"\n',
      );
      const active = await startHolder(path.join(scene.work, "holder-listen"), [5022, 5080]);
      holders.push(active);
      const stubDir = active.makeStub(path.join(scene.work, "stub-listen"), { killOnStop: true });
      process.env.PATH = `${stubDir}:${realPath}`;
      const preflight = OPS.__test.preflightChecks(ctx, bpkg, "preflight-active-listening");
      assert.equal(preflight.service.active, "active");
      assert.ok(
        preflight.checks.some((check) => check.name === "gateway-port-free" && check.status === "deferred"),
        "active-service listening ports are deferred until the confirmed stop",
      );
      const upgrade = runUpgrade(bExtract, bArchive, scene, [], { PATH: `${stubDir}:${realPath}` });
      assert.equal(upgrade.status, ENGINE.EXIT_OK, `active listening service upgrade failed: ${combinedOutput(upgrade)}`);
      assert.equal(readLedger(scene).phase, "completed");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "transient verification stopped after upgrade");
      await waitFree([active]);

      // Active service holds the lock but a foreign listener occupies the
      // configured gateway port after the stop: preflight defers, stop is
      // confirmed, the post-stop re-check rejects without rewriting files.
      const foreign = await listenOn("127.0.0.1", 0);
      const foreignPort = foreign.port;
      try {
        fs.writeFileSync(
          ctx.configPath,
          `[daemon]\nport = 0\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${foreignPort}"\n`,
        );
        const programBefore = fileSha256(path.join(scene.installDir, "bin", "nexcabd"));
        const dbBefore = fileSha256(scene.dbPath);
        const configBefore = fileSha256(ctx.configPath);
        const active2 = await startHolder(path.join(scene.work, "holder-foreign"), []);
        holders.push(active2);
        const stubDir2 = active2.makeStub(path.join(scene.work, "stub-foreign-port"), { killOnStop: true });
        process.env.PATH = `${stubDir2}:${realPath}`;
        const rejected = runUpgrade(bExtract, bArchive, scene, [], { PATH: `${stubDir2}:${realPath}` });
        assert.equal(rejected.status, ENGINE.EXIT_REJECTED, `post-stop foreign port occupancy must reject: ${combinedOutput(rejected)}`);
        assert.match(combinedOutput(rejected), /foreign process|occupied/i);
        assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "program unchanged after post-stop port rejection");
        assert.equal(fileSha256(scene.dbPath), dbBefore, "database unchanged after post-stop port rejection");
        assert.equal(fileSha256(ctx.configPath), configBefore, "config unchanged after post-stop port rejection");
        await waitFree([active2]);
        fs.rmSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), { force: true });

        // Stop cannot be confirmed (stop rc != 0, lock still held): reject
        // before any rewrite and leave the holder/scene untouched.
        const active3 = await startHolder(path.join(scene.work, "holder-stopfail"), []);
        holders.push(active3);
        const stubDir3 = active3.makeStub(path.join(scene.work, "stub-stopfail"), { killOnStop: false, stopRc: 1 });
        process.env.PATH = `${stubDir3}:${realPath}`;
        const rejectedStop = runUpgrade(bExtract, bArchive, scene, [], { PATH: `${stubDir3}:${realPath}` });
        assert.notEqual(rejectedStop.status, ENGINE.EXIT_OK, `unconfirmed stop must reject: ${combinedOutput(rejectedStop)}`);
        assert.match(combinedOutput(rejectedStop), /confirmed stopped|stop unconfirmed|failed/i);
        assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "program unchanged when stop is unconfirmed");
        assert.equal(fileSha256(scene.dbPath), dbBefore, "database unchanged when stop is unconfirmed");
        await waitFree([active3]);
      } finally {
        await closeServer(foreign.server);
        fs.writeFileSync(ctx.configPath, originalConfig);
      }
    } finally {
      process.env.PATH = realPath;
      for (const item of holders) killHolder(item.holder);
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });
});


test("gateway socket ownership matches the configured bind address across same-port addresses", async () => {
  const statusFields = { software_version: "0.1.0", node_id: "fixture-node-id", schema_version: "1" };
  const foreignListenerScript = `import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if ":" in host:
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
sock.bind((host, port))
sock.listen(8)
sys.stdout.write("ready\\n")
sys.stdout.flush()
time.sleep(60)
`;
  const spawnForeign = async (host, port) => {
    const child = spawn("python3", ["-c", foreignListenerScript, host, String(port)], { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    try {
      await waitFor(
        () => out.includes("ready") && OPS.__test.listenerPids(port, host).includes(child.pid),
        15000,
        `foreign listener ${host}:${port} did not become ready`,
      );
      return child;
    } catch (error) {
      child.kill("SIGKILL");
      throw error;
    }
  };
  // Same port on different IPv4 addresses: only the exact configured
  // address belongs to each PID.
  {
    const { server, port } = await listenOn("127.0.0.1", 0);
    let foreign;
    try {
      foreign = await spawnForeign("127.0.0.2", port);
      const onConfigured = OPS.__test.listenerPids(port, "127.0.0.1");
      const onForeign = OPS.__test.listenerPids(port, "127.0.0.2");
      assert.ok(onConfigured.includes(process.pid), "configured address listener matched");
      assert.ok(!onConfigured.includes(foreign.pid), "different IPv4 address on the same port must not match");
      assert.ok(onForeign.includes(foreign.pid), "foreign address matched on its own address");
      assert.ok(!onForeign.includes(process.pid), "configured listener is not attributed to the foreign address");
      // A daemon PID on a different address must not satisfy verification
      // even though the old port-only lookup would have matched it.
      const f = makeSystemdVerifyFixture("gw-diff-address-fail", {
        statusFields,
        gateway: `127.0.0.1:${port}`,
        mainPid: foreign.pid,
      });
      const { thrown } = runSystemdVerify(f);
      assert.ok(thrown instanceof ENGINE.UpgradeError, "different-address listener must not pass ownership verification");
      assert.match(thrown.message, /different local address|unrelated process/i);
      const ok = makeSystemdVerifyFixture("gw-diff-address-ok", {
        statusFields,
        gateway: `127.0.0.1:${port}`,
        mainPid: process.pid,
      });
      const success = runSystemdVerify(ok);
      assert.ok(!success.thrown, `configured-address listener should verify: ${success.thrown && success.thrown.message}`);
    } finally {
      killHolder(foreign);
      await closeServer(server);
    }
  }
  // Same port across IPv4 127.0.0.1 and IPv6 ::1.
  let v6 = null;
  try {
    v6 = await listenOn("::1", 0);
  } catch {
    v6 = null;
  }
  if (v6) {
    let foreign4;
    try {
      foreign4 = await spawnForeign("127.0.0.1", v6.port);
      const onV6 = OPS.__test.listenerPids(v6.port, "::1");
      const onV4 = OPS.__test.listenerPids(v6.port, "127.0.0.1");
      assert.ok(onV6.includes(process.pid), "IPv6 loopback listener matched for ::1");
      assert.ok(!onV6.includes(foreign4.pid), "IPv4 listener on the same port is not attributed to ::1");
      assert.ok(onV4.includes(foreign4.pid), "IPv4 listener matched for 127.0.0.1");
      assert.ok(!onV4.includes(process.pid), "IPv6 listener is not attributed to 127.0.0.1");
    } finally {
      killHolder(foreign4);
      await closeServer(v6.server);
    }
  }
  // Wildcard mapping: a wildcard listener matches configured 0.0.0.0 but
  // not a specific address; configured 0.0.0.0 maps to the loopback probe
  // address while a specific configured 127.0.0.1 does not match a wildcard
  // bind on the same port.
  {
    const { server, port } = await listenOn("0.0.0.0", 0);
    try {
      const wildcard = OPS.__test.listenerPids(port, "0.0.0.0");
      assert.ok(wildcard.includes(process.pid), "wildcard socket matched for 0.0.0.0");
      assert.ok(!OPS.__test.listenerPids(port, "127.0.0.1").includes(process.pid), "a specific address does not match a wildcard bind");
    } finally {
      await closeServer(server);
    }
    const loop = await listenOn("127.0.0.1", 0);
    try {
      assert.ok(OPS.__test.listenerPids(loop.port, "0.0.0.0").includes(process.pid), "configured wildcard maps to the loopback probe address");
    } finally {
      await closeServer(loop.server);
    }
  }
});


test("ledger no-service policy is honored on re-entry even when --service is passed", async () => {
  const port = await freeGatewayPort();
  const f = makeTransientVerifyFixture("policy-no-service", {
    daemonScript: stubDaemonListenPython(port),
    cliScript: STUB_CLI_READY,
    gateway: `127.0.0.1:${port}`,
  });
  const stubDir = path.join(makeTempDir("policy-no-service-stub"), "sysd");
  const stub = makeSystemctlStub(stubDir, { stop: 0, start: 0, active: "active", mainPid: 1234 });
  const preflight = {
    upgradeDeclaration: null,
    service: { ownership: "owned", managed_by_systemd: true, active: "active", enabled: "enabled" },
    targetVersion: "0.2.0",
    nodeId: "fixture-node-id",
    config: { daemon: { gateway: `127.0.0.1:${port}` } },
  };
  f.ledger.service = preflight.service;
  f.ledger.service_policy = false;
  f.ctx.options = { service: true };
  const realPath = process.env.PATH;
  let thrown = null;
  try {
    process.env.PATH = `${stub.binDir}:${realPath}`;
    OPS.__test.verifyUpgrade(f.ctx, f.ledger, preflight);
  } catch (error) {
    thrown = error;
  } finally {
    process.env.PATH = realPath;
    cleanupVerifyRuntime(f.ledger);
  }
  assert.ok(!thrown, `re-entry verification with ledger no-service policy must succeed: ${thrown && thrown.message}`);
  assert.equal(f.ledger.steps.verified && f.ledger.steps.verified.outcome, "ok");
  assert.ok(f.ledger.post_verified_db_sha256, "transient verification recorded the baseline");
  assert.doesNotMatch(stub.readLog(), /start nexcab\.service/, "re-entry must not start the systemd service despite --service");
});


test("gateway port 0 is a configuration failure and never skipped during verification", () => {
  const f = makeSystemdVerifyFixture("gw-port-zero", {
    statusFields: { software_version: "0.1.0", node_id: "fixture-node-id", schema_version: "1" },
    gateway: "127.0.0.1:0",
    mainPid: process.pid,
  });
  const { thrown } = runSystemdVerify(f);
  assert.ok(thrown instanceof ENGINE.UpgradeError, `gateway port 0 must fail verification, got ${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `config verification failure exits manual: ${thrown.message}`);
  assert.match(thrown.message, /gateway configuration error|port is 0/i);
  assert.match(f.stub.readLog(), /stop nexcab\.service/, "service stopped after the config verification failure");
});
