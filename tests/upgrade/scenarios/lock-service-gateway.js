"use strict";

// lock-service-gateway domain tests for the NexCab upgrade tool. Run through tests/upgrade/test-upgrade.js.

const { spawn, spawnSync } = require("node:child_process");
const assert = require("node:assert");
const { once } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const {
  ENGINE,
  FIXTURE_NODE_ID,
  callNative,
  fileSha256,
  run,
  makeTempDir,
  buildLinuxPackage,
  buildSuccessorPackage,
  extractArchive,
  freeLoopbackPort,
  runUpgrade,
  readLedger,
  parseUpgradeJson,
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
  makeSystemdVerifyFixture,
  stubVerificationDaemon,
  NETWORK_FIXTURE,
} = require("../fixtures/scene.cjs");

function stopUserService(ctx, timeout_ms) {
  return callNative({ op: "service-stop", ctx, timeout_ms });
}

function verifyUpgrade(ctx, ledger, preflight, env) {
  try {
    callNative({ op: "service-verify", ctx, ledger, preflight }, env);
  } finally {
    const saved = readFileIfExists(ctx.stateFile);
    if (saved) Object.assign(ledger, JSON.parse(saved));
  }
}

function runSystemdVerify(f) {
  try {
    const result = verifyUpgrade(f.ctx, f.ledger, f.preflight, { PATH: f.stub.binDir + ":" + process.env.PATH });
    return { result, thrown: null };
  } catch (thrown) {
    return { thrown, result: null };
  }
}

function listenerMatches(port, host, pid) {
  const address = host.includes(":") ? "[" + host + "]:" + port : host + ":" + port;
  return callNative({ op: "service-listener", address, pid });
}

async function stopDatabaseHolder(holder) {
  if (!holder.pid || holder.exitCode !== null || holder.signalCode !== null) return;
  holder.kill("SIGTERM");
  try {
    await waitChildExit(holder, 5000);
  } catch (error) {
    killHolder(holder);
    throw error;
  }
}


async function withManagedVerifyFixture(label, options, managedListener, check) {
  const f = await makeSystemdVerifyFixture(label, { ...options, managedListener });
  await withStartedHolder(f.holder, () => check(f));
}

async function withStartedHolder(holder, check) {
  try {
    // A failed spawn emits error without a PID or an exit event.
    await once(holder, "spawn");
    await check();
  } finally {
    await stopDatabaseHolder(holder);
  }
}

test("managed holder reports spawn failure without waiting for an exit event", async () => {
  const missing = path.join(makeTempDir("missing-holder"), "missing");
  const holder = spawn(missing, [], { stdio: "ignore", detached: true });
  await assert.rejects(
    withStartedHolder(holder, () => assert.fail("unstarted holder was used")),
    { code: "ENOENT" },
  );
  assert.equal(holder.pid, undefined);
});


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
      const result = stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /exited (?:exit status: )?3/);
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
      const result = stopUserService(ctx, 2000);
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
      const result = stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /instance lock: held/);
    } finally {
      process.env.PATH = realPath;
      killHolder(holder);
    }
  }

  // Unsafe lock evidence cannot confirm a stop. Removing flock from PATH
  // alone has no effect on the native lock probe.
  {
    const dir = path.join(base, "lock-unavailable");
    const stub = makeSystemctlStub(dir, { stop: 0, active: "inactive" });
    const ctx = serviceTestContext(dir);
    const actualLock = path.join(dir, "actual.lock");
    fs.writeFileSync(actualLock, "", { mode: 0o600, flag: "wx" });
    fs.symlinkSync(actualLock, ctx.lockPath);
    process.env.PATH = stub.binDir;
    try {
      const result = stopUserService(ctx, 2000);
      assert.equal(result.confirmed, false);
      assert.match(result.detail || "", /instance lock: unavailable/);
      fs.unlinkSync(ctx.lockPath);
      fs.renameSync(actualLock, ctx.lockPath);
      assert.equal(stopUserService(ctx, 2000).confirmed, true);
    } finally {
      process.env.PATH = realPath;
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
      configPath: scene.configPath,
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
      config: { daemon: { gateway: `127.0.0.1:${scene.gatewayPort}` } },
    };
    const holder = holdInstanceLock(scene.lockPath);
    const realPath = process.env.PATH;
    let thrown = null;
    try {
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "held", 15000, "the test lock holder did not take the lock");
      process.env.PATH = `${stub.binDir}:${realPath}`;
      verifyUpgrade(ctx, ledger, preflight);
    } catch (error) {
      thrown = error;
    } finally {
      process.env.PATH = realPath;
      killHolder(holder);
    }
    assert.ok(thrown instanceof Error, `verifyUpgrade must fail, got: ${thrown}`);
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
  const f = await makeVerifyFixture("sysd-confirmed-run");
  const liveDigest = fileSha256(f.dbPath);
  const preflight = {
    upgradeDeclaration: null,
    service: { managed_by_systemd: true, active: "active" },
    targetVersion: "0.1.0",
    nodeId: FIXTURE_NODE_ID,
    config: f.config,
  };
  const realPath = process.env.PATH;
  let thrown = null;
  try {
    process.env.PATH = `${stub.binDir}:${realPath}`;
    verifyUpgrade(f.ctx, f.ledger, preflight);
  } catch (error) {
    thrown = error;
  } finally {
    process.env.PATH = realPath;
  }
  assert.ok(thrown instanceof Error, `verifyUpgrade must fail, got: ${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `confirmed stop must go to manual recovery, got ${thrown.exitClass}: ${thrown.message}`);
  assert.match(thrown.message, /confirmed stopped/i);
  assert.equal(f.ledger.phase, "needs-manual");
  assert.equal(fileSha256(f.dbPath), liveDigest, "the new database is preserved (no rollback)");
  assert.ok(fs.existsSync(f.oldDbPath), "the old database copy is preserved for explicit cleanup");
  const starts = stub.readLog().split("\n").filter((line) => /start nexcab\.service/.test(line));
  assert.equal(starts.length, 1, `only the post-switch start attempt is expected; log:\n${stub.readLog()}`);
  assert.ok(fs.existsSync(f.backupDir), "the backup is kept");
});


test("a daemon that exits during the readiness wait fails promptly (no full-timeout wait)", async () => {
  const f = await makeTransientVerifyFixture("transient-early-exit", {
    daemonScript: STUB_DAEMON_EARLY_EXIT,
    cliScript: STUB_CLI_NEVER_READY,
  });
  const preflight = makeTransientPreflight(f);
  let thrown = null;
  const startedAt = Date.now();
  try {
    verifyUpgrade(f.ctx, f.ledger, preflight);
  } catch (error) {
    thrown = error;
  } finally {
    cleanupVerifyRuntime(f.ledger);
  }
  const elapsed = Date.now() - startedAt;
  assert.ok(thrown instanceof Error, `verifyUpgrade must fail, got: ${thrown}`);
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
  const port = await freeLoopbackPort();
  await withManagedVerifyFixture("sysd-verify-ok", {
    statusFields: {
      software_version: "0.1.0",
      node_id: FIXTURE_NODE_ID,
      schema_version: "1",
    },
    gateway: `127.0.0.1:${port}`,
  }, { host: "127.0.0.1", port }, (f) => {
    const { thrown, result } = runSystemdVerify(f);
    assert.ok(!thrown, `systemd verification should succeed: ${thrown && thrown.message}`);
    assert.equal(result, undefined);
    assert.equal(f.ledger.steps.verified && f.ledger.steps.verified.outcome, "ok");
    assert.ok(f.ledger.post_verified_db_sha256, "verified database baseline recorded");
    assert.match(f.ledger.post_verified_snapshot_sha256, /^[0-9a-f]{64}$/, "verified online WAL snapshot recorded");
    assert.match(f.stub.readLog(), /start nexcab\.service/);
  });

  const failureCases = [
    {
      label: "service list unreachable",
      fixture: () =>
        makeSystemdVerifyFixture("sysd-verify-list", {
          statusFields: { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" },
          serviceListStatus: 1,
        }),
      expect: /service list is not reachable/,
    },
    {
      label: "gateway not listening",
      fixture: async () =>
        makeSystemdVerifyFixture("sysd-verify-gateway", {
          statusFields: { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" },
          gateway: `127.0.0.1:${await freeLoopbackPort()}`,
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
          statusFields: { software_version: "0.1.0", node_id: FIXTURE_NODE_ID },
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
    assert.ok(thrown instanceof Error, `${item.label}: expected an UpgradeError, got result=${result} thrown=${thrown}`);
    assert.match(thrown.message, item.expect, `${item.label}: unexpected message: ${thrown.message}`);
    assert.equal(f.ledger.phase, "needs-manual", `${item.label}: failure must keep the scene stopped for manual recovery`);
    assert.ok(f.ledger.failure && f.ledger.failure.manual_path, `${item.label}: manual recovery path recorded`);
    assert.match(f.stub.readLog(), /stop nexcab\.service/, `${item.label}: stop attempted before evidence decision`);
  }
});


test("the database gate rejects a managed start without requesting a stop", async () => {
  const f = await makeSystemdVerifyFixture("sysd-db-before-start", {
    statusFields: { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" },
  });
  f.stub = makeSystemctlStub(path.join(f.dir, "observe-only"), { active: "active" });
  const companion = f.dbPath + "-journal";
  const bytes = Buffer.from("pre-start companion evidence");
  fs.writeFileSync(companion, bytes);
  const { thrown } = runSystemdVerify(f);
  assert.equal(thrown?.exitClass, ENGINE.EXIT_MANUAL, thrown?.message);
  assert.match(thrown.message, /pre-start database companion file.*-journal/);
  assert.match(thrown.message, /stop unconfirmed/);
  assert.doesNotMatch(f.stub.readLog(), /(?:start|stop) nexcab\.service/);
  assert.equal(f.ledger.phase, "needs-manual");
  assert.equal(f.ledger.steps.verified?.result_at, undefined);
  assert.equal(f.ledger.post_verified_db_sha256, null);
  assert.deepEqual(fs.readFileSync(companion), bytes);
});


test("managed readiness cannot publish verification with invalid database evidence", async () => {
  const statusFields = { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" };
  const { server, port } = await listenEphemeral();
  try {
    for (const { name, code, problem } of [
      {
        name: "foreign-key",
        code: [
          'const { DatabaseSync } = require("node:sqlite");',
          'const db = new DatabaseSync(process.argv[1], { enableForeignKeyConstraints: false });',
          'db.exec("PRAGMA synchronous = FULL; CREATE TABLE fixture_fk (node_id TEXT REFERENCES local_identity(node_id)); INSERT INTO fixture_fk VALUES (\'missing-identity\')");',
          'db.close();',
        ].join("\n"),
        problem: /post-verification database failed foreign_key_check/,
      },
      {
        name: "companion",
        code: 'require("node:fs").writeFileSync(process.argv[1] + "-journal", "post-start companion evidence");',
        problem: /post-verification database companion file.*-journal/,
      },
    ]) {
      const f = await makeSystemdVerifyFixture("sysd-db-after-start-" + name, {
        statusFields,
        gateway: "127.0.0.1:" + port,
        serviceListCommand: (scene) => [process.execPath, "-e", code, scene.dbPath],
      });
      const { thrown } = runSystemdVerify(f);
      assert.equal(thrown?.exitClass, ENGINE.EXIT_MANUAL, thrown?.message);
      assert.match(thrown.message, problem);
      assert.match(f.stub.readLog(), /start nexcab\.service/);
      assert.match(f.stub.readLog(), /stop nexcab\.service/);
      assert.equal(f.ledger.phase, "needs-manual");
      assert.equal(f.ledger.failure.step, "verified");
      assert.equal(f.ledger.steps.verified?.result_at, undefined);
      assert.equal(f.ledger.post_verified_db_sha256, null);
      assert.ok(fs.existsSync(f.oldDbPath) && fs.existsSync(f.backupDir));
      if (name === "companion") {
        assert.equal(fs.readFileSync(f.dbPath + "-journal", "utf8"), "post-start companion evidence");
        assert.equal(fileSha256(f.dbPath), f.liveDigest);
      } else {
        assert.notEqual(fileSha256(f.dbPath), f.liveDigest, "persisted database failure evidence survives");
      }
    }
  } finally {
    await closeServer(server);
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

    // Do not discard a leading BOM or replace malformed UTF-8 with U+FFFD.
    // Neither kind of invalid evidence can authorize actions on this install.
    const service = path.join(scene.installDir, "service", "nexcab-service.sh");
    const gates = [
      ...["install.sh", "uninstall.sh"].map((script) => [
        path.join(bExtract, script), "--prefix", scene.prefix, "--home", scene.home, "--no-service",
      ]),
      [service, "start"], [service, "enable"],
    ];
    const invalidUtf8 = Buffer.concat([Buffer.from('{"invalid":"'), Buffer.from([0xff]), Buffer.from('",' + completedBytes.slice(1))]);
    for (const bad of [Buffer.from("\uFEFF" + completedBytes), invalidUtf8]) {
      fs.writeFileSync(stateFile, bad);
      for (const args of gates) {
        const blocked = run("bash", args, { env: {
          ...process.env, HOME: scene.homeRoot, XDG_CONFIG_HOME: path.join(scene.work, "no-units"),
        } });
        assert.notEqual(blocked.status, 0);
        assert.match(combinedOutput(blocked), /unfinished upgrade or invalid ledger/);
        assert.deepEqual(fs.readFileSync(stateFile), bad);
        assert.ok(fs.existsSync(scene.installDir));
      }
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
    // Keep the lock until the parent closes the pipe, even on slow builds.
    // With --no-fork the reader is the only process that inherits the lock.
    const holder = spawn("flock", ["-xnF", lockPath, "cat"], { stdio: ["pipe", "ignore", "ignore"] });
    const conflict = 91;
    const lockStatus = () => spawnSync("flock", ["-xn", "-E", String(conflict), lockPath, "true"]).status;
    const assertHeld = (step) => assert.equal(lockStatus(), conflict, `upgrade lock lost during ${step}`);
    try {
      await waitFor(() => lockStatus() === conflict, 15000, "the bash-compatible lock holder did not take the lock");
      result = runUpgrade(bExtract, bArchive, scene);
      assertHeld("upgrade");
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `upgrade vs lock: ${combinedOutput(result)}`);
      const installed = run("bash", [path.join(bExtract, "install.sh"), "--prefix", scene.prefix, "--home", scene.home, "--no-service"], {
        env: { ...process.env, HOME: scene.homeRoot },
      });
      assertHeld("install");
      assert.notEqual(installed.status, 0, "install must be rejected while the upgrade lock is held");
      assert.match(combinedOutput(installed), /in progress|upgrade lock|flock/i);
      assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "install changed the program while locked");
      const uninstall = run("bash", [path.join(bExtract, "uninstall.sh"), "--prefix", scene.prefix, "--home", scene.home], {
        env: { ...process.env, HOME: scene.homeRoot },
      });
      assertHeld("uninstall");
      assert.notEqual(uninstall.status, 0, "uninstall must be rejected while the upgrade lock is held");
      assert.match(combinedOutput(uninstall), /in progress|upgrade lock|flock/i);
      assert.ok(fs.existsSync(path.join(scene.installDir, "bin", "nexcabd")), "uninstall removed the program while locked");
      // Terminal (completed) --recover is a read-only no-op that does not
      // acquire or write the upgrade lock, even while another process holds
      // it. It must return 0 without modifying the ledger/state/DB/program.
      const recover = runUpgradeTool(bExtract, recoverArgs(scene), scene);
      assertHeld("completed recover");
      assert.equal(recover.status, ENGINE.EXIT_OK, `completed read-only recover must exit 0 despite held lock: ${combinedOutput(recover)}`);
      assert.match(combinedOutput(recover), /read-only|no-op/i, "completed recover reports read-only no-op");
      assert.deepEqual(snapshotTree(stateDir), stateDirBefore, "read-only completed recover wrote no state or lock file");
      assert.equal(fs.readFileSync(stateFile, "utf8"), ledgerBefore, "read-only completed recover did not modify the ledger");
      assert.deepEqual(snapshotTree(scene.installDir), programBeforeTree, "read-only completed recover did not modify the program");
      assert.equal(fileSha256(scene.dbPath), dbDigestBefore, "read-only completed recover did not modify the database");
      const restore = runUpgradeTool(
        bExtract,
        [
          "--restore", backupDir,
          "--prefix", scene.prefix,
          "--home", scene.home,
          "--restore-prefix", path.join(scene.homeRoot, "lock-restore-prefix"),
          "--restore-home", path.join(scene.homeRoot, "lock-restore-home"),
          "--json",
        ],
        scene,
      );
      assertHeld("restore");
      assert.equal(restore.status, ENGINE.EXIT_REJECTED, `restore vs lock: ${combinedOutput(restore)}`);
      assert.ok(
        !fs.existsSync(path.join(scene.homeRoot, "lock-restore-prefix")) &&
          !fs.existsSync(path.join(scene.homeRoot, "lock-restore-home")),
        "restore rejected by the held lock did not create new-root targets",
      );
      assert.equal(fileSha256(scene.dbPath), dbDigestBefore, "locked concurrency did not change the database");
    } finally {
      holder.stdin.end();
      const result = await waitChildExit(holder, 5000).catch(async (error) => {
        holder.kill("SIGKILL");
        await waitChildExit(holder, 5000);
        throw error;
      });
      assert.deepEqual(result, { code: 0, signal: null }, "the lock holder exited normally after EOF");
    }
    await waitFor(() => lockStatus() === 0, 15000, "the lock was not released after closing the pipe");
  });
});


test("active managed service holding the instance lock is allowed into the stop path; gateway preflight uses the configured address", async () => {
  await withScene("active-service-lock", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const configHome = path.join(scene.work, "systemd-config");
    const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
    const configPath = scene.configPath;
    const managerEnv = { XDG_CONFIG_HOME: configHome };
    const originalConfig = fs.readFileSync(configPath);

    // Preflight rejects an occupied gateway on an explicit IPv4 address,
    // IPv6 loopback and the default 5080 (never skipped).
    const checkRejected = () => {
      const result = runUpgrade(bExtract, bArchive, scene, ["--dry-run"], managerEnv);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, combinedOutput(result));
      assert.match(combinedOutput(result), /gateway-port-free/);
      assert.match(combinedOutput(result), /gateway port configured by daemon\.gateway is occupied/);
      assert.equal(readLedger(scene), null, "a rejected dry run does not start a ledger");
    };
    const v4 = await listenOn("127.0.0.1", 0);
    try {
      const nodePort = await freeLoopbackPort([v4.port]);
      fs.writeFileSync(configPath, `[daemon]\nport = ${nodePort}\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${v4.port}"\n`);
      checkRejected();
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
        const nodePort = await freeLoopbackPort([v6.port]);
        fs.writeFileSync(configPath, `[daemon]\nport = ${nodePort}\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "[::1]:${v6.port}"\n`);
        checkRejected();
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
      const nodePort = await freeLoopbackPort([5080]);
      fs.writeFileSync(configPath, `[daemon]\nport = ${nodePort}\nlisten = ["127.0.0.1"]\nmode = "passive"\n`);
      checkRejected();
    } finally {
      if (defaultListener) await closeServer(defaultListener.server);
      fs.writeFileSync(configPath, originalConfig);
    }

    // Only the managed-service phase has a unit; gateway checks must not query the host manager.
    writeOwnedUnit(unitPath, scene.installDir, scene.home);
    // A real flock holder with the active managed unit's MainPID is allowed.
    const holderDir = path.join(scene.work, "active-holder");
    fs.mkdirSync(holderDir, { recursive: true });
    const pidFile = path.join(holderDir, "daemon.pid");
    const stateFile = path.join(holderDir, "active");
    fs.writeFileSync(stateFile, "active\n");
    const holder = spawn("flock", ["-xnF", scene.lockPath, process.execPath, NETWORK_FIXTURE, "hold", pidFile, scene.dbPath], { stdio: "ignore" });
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
      const rejected = runUpgrade(bExtract, bArchive, scene, ["--dry-run"], {
        ...managerEnv, PATH: mismatchStubDir + ":" + realPath,
      });
      assert.equal(rejected.status, ENGINE.EXIT_REJECTED, combinedOutput(rejected));
      assert.match(combinedOutput(rejected), /instance lock/);

      const matched = runUpgrade(bExtract, bArchive, scene, ["--dry-run"], {
        ...managerEnv, PATH: matchStubDir + ":" + realPath,
      });
      assert.equal(matched.status, ENGINE.EXIT_OK, combinedOutput(matched));
      assert.ok(parseUpgradeJson(matched.stdout).checks.some(
        (check) => check.name === "instance-lock" && check.status === "ok",
      ), "active managed service lock holder is accepted");
      assert.equal(readLedger(scene), null, "a successful dry run does not start a ledger");
      // Full upgrade with --no-service through the active-service stop path:
      // preflight accepts, systemctl stop runs (killing the holder), the
      // instance lock becomes free and the transient verification completes.
      const upgrade = runUpgrade(bExtract, bArchive, scene, [], {
        ...managerEnv,
        PATH: `${matchStubDir}:${realPath}`,
      });
      assert.equal(upgrade.status, ENGINE.EXIT_OK, `active-service upgrade failed: ${combinedOutput(upgrade)}`);
      assert.equal(readLedger(scene).phase, "completed");
      assert.match(readFileIfExists(path.join(scene.work, "stub-match", "calls.log")), /stop nexcab\.service/);
    } finally {
      if (sleepHolder) killHolder(sleepHolder);
      await stopDatabaseHolder(holder);
    }
  });
});


test("gateway verification supports default 5080, IPv6, explicit addresses and rejects unrelated listeners", async () => {
  const statusFields = { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" };

  const runSuccessWithListener = ({ host, port, gateway, config }) =>
    withManagedVerifyFixture(`gw-${host.replace(/[^a-z0-9]/gi, "")}-${port}`, {
      statusFields,
      gateway: gateway || `${host}:${port}`,
      config,
    }, { host, port }, (f) => {
      const { thrown } = runSystemdVerify(f);
      assert.ok(!thrown, `gateway verification should succeed for ${gateway || f.preflight.config.daemon.gateway || "default"}: ${thrown && thrown.message}`);
    });

  // Explicit IPv4 address.
  await runSuccessWithListener({ host: "127.0.0.1", port: await freeLoopbackPort() });

  // IPv6 loopback [::1]:port (skipped only when the host lacks IPv6).
  let v6;
  try {
    v6 = await listenOn("::1", 0);
  } catch {
    v6 = null;
  }
  if (v6) {
    await closeServer(v6.server);
    await runSuccessWithListener({ host: "::1", port: v6.port, gateway: `[::1]:${v6.port}` });
  }
  // Explicit wildcard maps the connect probe to loopback.
  {
    const port = await freeLoopbackPort();
    await runSuccessWithListener({ host: "127.0.0.1", port, gateway: `0.0.0.0:${port}` });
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
    await closeServer(defaultServer.server);
    await runSuccessWithListener({
      host: "127.0.0.1",
      port: 5080,
      config: { daemon: {} },
    });
    const f = await makeSystemdVerifyFixture("gw-default-missing", {
      statusFields,
      config: { daemon: {} },
      mainPid: process.pid,
    });
    const { thrown } = runSystemdVerify(f);
    assert.ok(thrown instanceof Error, "missing default 5080 listener must fail verification");
    assert.match(thrown.message, /gateway port configured by daemon\.gateway is not listening/);
  }
  // Unrelated listener on the configured port: the listener PID does not
  // belong to the started daemon pid -> rejected.
  {
    const { server, port } = await listenOn("127.0.0.1", 0);
    const unrelated = spawn("sleep", ["30"], { stdio: "ignore" });
    try {
      const f = await makeSystemdVerifyFixture("gw-unrelated", {
        statusFields,
        gateway: `127.0.0.1:${port}`,
        mainPid: unrelated.pid,
      });
      const { thrown } = runSystemdVerify(f);
      assert.ok(thrown instanceof Error, "unrelated listener must not pass verification");
      assert.match(thrown.message, /unrelated process|not listening/);
    } finally {
      unrelated.kill("SIGKILL");
      await closeServer(server);
    }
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
    const configHome = path.join(scene.work, "systemd-config");
    const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
    const configPath = scene.configPath;
    const managerEnv = { XDG_CONFIG_HOME: configHome };
    writeOwnedUnit(unitPath, scene.installDir, scene.home);
    const originalConfig = fs.readFileSync(configPath);
    const startHolder = async (dir, ports) => {
      fs.mkdirSync(dir, { recursive: true });
      const pidFile = path.join(dir, "holder.pid");
      const readyFile = path.join(dir, "ready");
      const stateFile = path.join(dir, "active");
      fs.writeFileSync(stateFile, "active\n");
      const holder = spawn("flock", ["-xnF", scene.lockPath, process.execPath, NETWORK_FIXTURE, "hold", pidFile, scene.dbPath, readyFile, JSON.stringify(ports)], { stdio: "ignore" });
      try {
        await waitFor(() => fs.existsSync(readyFile) && ENGINE.probeInstanceLock(scene.lockPath) === "held",
          15000, "active holder did not acquire the lock/bind ports");
      } catch (error) {
        await stopDatabaseHolder(holder);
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
      for (const item of items) await stopDatabaseHolder(item.holder);
      await waitFor(() => ENGINE.probeInstanceLock(scene.lockPath) === "free", 15000, "holder lock did not release");
    };

    const realPath = process.env.PATH;
    const holders = [];
    try {
      // Use two separate loopback ports so the managed-service fixture can
      // coexist with any instance on the default ports.
      const { nodePort, gatewayPort } = scene;
      fs.writeFileSync(
        configPath,
        "[daemon]\nport = " + nodePort + '\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:' + gatewayPort + '"\n',
      );
      const active = await startHolder(path.join(scene.work, "holder-listen"), [nodePort, gatewayPort]);
      holders.push(active);
      const stubDir = active.makeStub(path.join(scene.work, "stub-listen"), { killOnStop: true });
      const dryRun = runUpgrade(bExtract, bArchive, scene, ["--dry-run"], {
        ...managerEnv, PATH: stubDir + ":" + realPath,
      });
      assert.equal(dryRun.status, ENGINE.EXIT_OK, combinedOutput(dryRun));
      const preflight = parseUpgradeJson(dryRun.stdout);
      assert.equal(readLedger(scene), null, "a successful dry run does not start a ledger");
      for (const name of ["node-port-free", "gateway-port-free"]) {
        assert.ok(preflight.checks.some((check) => check.name === name && check.status === "deferred"),
          name + " is deferred until the managed service stop is confirmed");
      }
      const upgrade = runUpgrade(bExtract, bArchive, scene, [], { ...managerEnv, PATH: `${stubDir}:${realPath}` });
      assert.equal(upgrade.status, ENGINE.EXIT_OK, `active listening service upgrade failed: ${combinedOutput(upgrade)}`);
      assert.equal(readLedger(scene).phase, "completed");
      assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "transient verification stopped after upgrade");
      await waitFree([active]);

      // Active service holds the lock but a foreign listener occupies the
      // configured gateway port after the stop: preflight defers, stop is
      // confirmed, the post-stop re-check rejects without rewriting files.
      const foreign = await listenOn("127.0.0.1", await freeLoopbackPort([nodePort, gatewayPort]));
      const foreignPort = foreign.port;
      try {
        const nodePort = await freeLoopbackPort([foreignPort]);
        fs.writeFileSync(
          configPath,
          `[daemon]\nport = ${nodePort}\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${foreignPort}"\n`,
        );
        const programBefore = fileSha256(path.join(scene.installDir, "bin", "nexcabd"));
        const dbBefore = fileSha256(scene.dbPath);
        const configBefore = fileSha256(configPath);
        const active2 = await startHolder(path.join(scene.work, "holder-foreign"), []);
        holders.push(active2);
        const stubDir2 = active2.makeStub(path.join(scene.work, "stub-foreign-port"), { killOnStop: true });
        const rejected = runUpgrade(bExtract, bArchive, scene, [], { ...managerEnv, PATH: `${stubDir2}:${realPath}` });
        assert.equal(rejected.status, ENGINE.EXIT_REJECTED, `post-stop foreign port occupancy must reject: ${combinedOutput(rejected)}`);
        assert.match(combinedOutput(rejected), /foreign process|occupied/i);
        assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "program unchanged after post-stop port rejection");
        assert.equal(fileSha256(scene.dbPath), dbBefore, "database unchanged after post-stop port rejection");
        assert.equal(fileSha256(configPath), configBefore, "config unchanged after post-stop port rejection");
        await waitFree([active2]);
        fs.rmSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), { force: true });

        // A foreign listener on only the transformed gateway also has to be
        // detected after stop confirmation, before backing up or cutting over.
        fs.writeFileSync(configPath, originalConfig);
        const targetArchive = buildSuccessorPackage(scene.work, "post-stop-target-port", {
          version: "0.1.0",
          fromVersions: ["0.1.0"],
          schemaFrom: 1,
          schemaTo: 1,
          plan: [],
          transform: { set: { "daemon.gateway": `127.0.0.1:${foreignPort}` } },
          expectRootKeys: ["daemon"],
        });
        const targetExtract = extractArchive(targetArchive, path.join(scene.work, "extract-post-stop-target"));
        const activeWithTransform = await startHolder(path.join(scene.work, "holder-transform"), []);
        holders.push(activeWithTransform);
        const stubTransform = activeWithTransform.makeStub(path.join(scene.work, "stub-transform"));
        const env = { ...managerEnv, PATH: `${stubTransform}:${realPath}` };
        const preview = runUpgrade(targetExtract, targetArchive, scene, ["--dry-run"], env);
        assert.equal(preview.status, ENGINE.EXIT_OK, combinedOutput(preview));
        assert.equal(readLedger(scene), null, "the preview has not started an upgrade");
        assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "held", "the preview did not stop the service");
        const transformed = runUpgrade(targetExtract, targetArchive, scene, [], env);
        const transformOutput = combinedOutput(transformed);
        assert.equal(transformed.status, ENGINE.EXIT_REJECTED, transformOutput);
        assert.match(transformOutput, /after stop/i);
        assert.match(transformOutput, /gateway/i);
        assert.match(transformOutput, /occupied|foreign process/i);
        assert.equal(ENGINE.probeInstanceLock(scene.lockPath), "free", "the instance lock was released after stop");
        assert.ok(foreign.server.listening, "the foreign target listener is still running");
        const transformLedger = readLedger(scene);
        assert.equal(transformLedger.phase, "failed");
        assert.equal(transformLedger.steps["backed-up"], undefined, "the post-stop rejection precedes backup");
        assert.equal(transformLedger.steps.switched, undefined, "the post-stop rejection precedes cutover");
        assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "program unchanged after transformed port rejection");
        assert.equal(fileSha256(scene.dbPath), dbBefore, "database unchanged after transformed port rejection");
        assert.deepEqual(fs.readFileSync(configPath), originalConfig, "source config unchanged after transformed port rejection");
        await waitFree([activeWithTransform]);
        fs.writeFileSync(configPath, `[daemon]\nport = ${nodePort}\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${foreignPort}"\n`);
        fs.rmSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"), { force: true });

        // Stop cannot be confirmed (stop rc != 0, lock still held): reject
        // before any rewrite and leave the holder/scene untouched.
        const active3 = await startHolder(path.join(scene.work, "holder-stopfail"), []);
        holders.push(active3);
        const stubDir3 = active3.makeStub(path.join(scene.work, "stub-stopfail"), { killOnStop: false, stopRc: 1 });
        const rejectedStop = runUpgrade(bExtract, bArchive, scene, [], { ...managerEnv, PATH: `${stubDir3}:${realPath}` });
        assert.notEqual(rejectedStop.status, ENGINE.EXIT_OK, `unconfirmed stop must reject: ${combinedOutput(rejectedStop)}`);
        assert.match(combinedOutput(rejectedStop), /confirmed stopped|stop unconfirmed|failed/i);
        assert.equal(fileSha256(path.join(scene.installDir, "bin", "nexcabd")), programBefore, "program unchanged when stop is unconfirmed");
        assert.equal(fileSha256(scene.dbPath), dbBefore, "database unchanged when stop is unconfirmed");
        await waitFree([active3]);
      } finally {
        await closeServer(foreign.server);
        fs.writeFileSync(configPath, originalConfig);
      }
    } finally {
      for (const item of holders) await stopDatabaseHolder(item.holder);
    }
  });
});


test("gateway socket ownership matches the configured bind address across same-port addresses", async () => {
  const statusFields = { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" };
  const spawnListener = async (host, port) => {
    const child = spawn(process.execPath, [NETWORK_FIXTURE, "listen", host, String(port)], { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    try {
      await waitFor(
        () => out.includes("ready") && listenerMatches(port, host, child.pid),
        15000,
        "listener " + host + ":" + port + " did not become ready",
      );
      return child;
    } catch (error) {
      killHolder(child);
      throw error;
    }
  };
  // Sibling processes on the same port cannot satisfy each other's address proof.
  {
    const port = await freeLoopbackPort();
    const foreign = await spawnListener("127.0.0.2", port);
    try {
      const gateway = "127.0.0.1:" + port;
      await withManagedVerifyFixture("gw-diff-address-ok", {
        statusFields, gateway,
      }, { host: "127.0.0.1", port }, async (configured) => {
        const success = runSystemdVerify(configured);
        assert.ok(!success.thrown, "configured-address listener should verify: " + (success.thrown && success.thrown.message));
        assert.ok(listenerMatches(port, "127.0.0.1", configured.holder.pid), "configured address listener matched");
        assert.ok(!listenerMatches(port, "127.0.0.1", foreign.pid), "different IPv4 address on the same port must not match");
        assert.ok(listenerMatches(port, "127.0.0.2", foreign.pid), "foreign address matched on its own address");
        assert.ok(!listenerMatches(port, "127.0.0.2", configured.holder.pid), "configured listener is not attributed to the foreign address");
        const f = await makeSystemdVerifyFixture("gw-diff-address-fail", {
          statusFields, gateway, mainPid: foreign.pid,
        });
        const { thrown } = runSystemdVerify(f);
        assert.ok(thrown instanceof Error, "different-address listener must not pass ownership verification");
        assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL);
        assert.match(thrown.message, /different local address|unrelated process/i);
      });
    } finally {
      killHolder(foreign);
    }
  }
  // Same port across IPv4 127.0.0.1 and IPv6 ::1.
  let availableV6;
  try {
    availableV6 = await listenOn("::1", 0);
  } catch {
    availableV6 = null;
  }
  if (availableV6) {
    const port = availableV6.port;
    await closeServer(availableV6.server);
    const v6 = await spawnListener("::1", port);
    let v4;
    try {
      v4 = await spawnListener("127.0.0.1", port);
      assert.ok(listenerMatches(port, "::1", v6.pid), "IPv6 loopback listener matched for ::1");
      assert.ok(!listenerMatches(port, "::1", v4.pid), "IPv4 listener on the same port is not attributed to ::1");
      assert.ok(listenerMatches(port, "127.0.0.1", v4.pid), "IPv4 listener matched for 127.0.0.1");
      assert.ok(!listenerMatches(port, "127.0.0.1", v6.pid), "IPv6 listener is not attributed to 127.0.0.1");
    } finally {
      killHolder(v6);
      killHolder(v4);
    }
  }
  // A wildcard listener matches its configured wildcard, and an unspecified
  // bind address uses the loopback target for the connection probe.
  {
    const { server, port } = await listenOn("0.0.0.0", 0);
    try {
      assert.ok(listenerMatches(port, "0.0.0.0", process.pid), "wildcard socket matched for 0.0.0.0");
      assert.ok(!listenerMatches(port, "127.0.0.1", process.pid), "a specific address does not match a wildcard bind");
    } finally {
      await closeServer(server);
    }
    const loop = await listenOn("127.0.0.1", 0);
    try {
      assert.ok(listenerMatches(loop.port, "0.0.0.0", process.pid), "configured wildcard maps to the loopback probe address");
    } finally {
      await closeServer(loop.server);
    }
  }
});


test("ledger no-service policy is honored on re-entry even when --service is passed", async () => {
  const port = await freeLoopbackPort();
  const daemonScript = stubVerificationDaemon(port).replace(
    ".listen({ host, port, backlog: 16 });",
    '.listen({ host, port, backlog: 16 }, () => fs.writeFileSync(path.join(process.env.XDG_RUNTIME_DIR, "verification-ready"), ""));',
  );
  const f = await makeTransientVerifyFixture("policy-no-service", {
    daemonScript,
    cliScript: STUB_CLI_READY.replace("  status)", '  status)\n    [ -e "$XDG_RUNTIME_DIR/verification-ready" ] || exit 1'),
    gateway: `127.0.0.1:${port}`,
  });
  const stubDir = path.join(makeTempDir("policy-no-service-stub"), "sysd");
  const stub = makeSystemctlStub(stubDir, { stop: 0, start: 0, active: "active", mainPid: 1234 });
  const preflight = {
    upgradeDeclaration: null,
    service: { ownership: "owned", managed_by_systemd: true, active: "active", enabled: "enabled" },
    targetVersion: "0.2.0",
    nodeId: FIXTURE_NODE_ID,
    config: { daemon: { gateway: `127.0.0.1:${port}` } },
  };
  f.ledger.service = preflight.service;
  f.ledger.service_policy = false;
  f.ctx.options = { service: true };
  const realPath = process.env.PATH;
  let thrown = null;
  try {
    process.env.PATH = `${stub.binDir}:${realPath}`;
    verifyUpgrade(f.ctx, f.ledger, preflight);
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


test("gateway port 0 is a configuration failure and never skipped during verification", async () => {
  const f = await makeSystemdVerifyFixture("gw-port-zero", {
    statusFields: { software_version: "0.1.0", node_id: FIXTURE_NODE_ID, schema_version: "1" },
    gateway: "127.0.0.1:0",
    mainPid: process.pid,
  });
  const { thrown } = runSystemdVerify(f);
  assert.ok(thrown instanceof Error, `gateway port 0 must fail verification, got ${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `config verification failure exits manual: ${thrown.message}`);
  assert.match(thrown.message, /daemon\.gateway/);
  assert.match(thrown.message, /non-zero/);
  assert.match(f.stub.readLog(), /stop nexcab\.service/, "service stopped after the config verification failure");
});
