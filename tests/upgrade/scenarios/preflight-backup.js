"use strict";

// preflight-backup domain tests for the NexCab upgrade tool. Run through tests/upgrade/test-upgrade.js.

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { withDatabase } = require("../fixtures/database.cjs");

const {
  ENGINE,
  WORKSPACE_VERSION,
  spawnNative,
  sha256,
  fileSha256,
  run,
  buildLinuxPackage,
  buildSuccessorPackage,
  extractArchive,
  runUpgrade,
  readLedger,
  combinedOutput,
  runUpgradeTool,
  setupScene,
  withScene,
  waitChildExit,
  killProcessGroup,
  repackWithManifestMutation,
} = require("../fixtures/scene.cjs");

function captureTree(root) {
  const result = {};
  const walk = (relative) => {
    const full = relative ? path.join(root, relative) : root;
    for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      const childFull = path.join(root, child);
      if (entry.isDirectory()) {
        walk(child);
      } else {
        const stats = fs.statSync(childFull);
        result[child] = {
          data: fs.readFileSync(childFull),
          mode: (stats.mode & 0o7777).toString(8).padStart(4, "0"),
        };
      }
    }
  };
  walk("");
  return result;
}

function treeDigestMap(root) {
  const result = {};
  for (const [relative, entry] of Object.entries(captureTree(root))) {
    result[relative] = `${entry.mode}:${sha256(entry.data)}`;
  }
  return result;
}


test("preflight rejects zero listener ports in the source config and successor transform", async () => {
  await withScene("reject-zero-listener-ports", WORKSPACE_VERSION, async (scene) => {
    const archive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
    const stateDir = path.join(scene.prefix, "lib", "nexcab-upgrade-state");
    const ledgerFile = path.join(stateDir, ".upgrade-state.json");
    const backups = path.join(scene.prefix, "backups");
    const manifest = path.join(scene.installDir, "manifest.json");
    const sourceConfig = fs.readFileSync(scene.configPath, "utf8") + "tcp_pool = [50000, 50999]\n";
    const invalidPorts = [
      { key: "gateway", field: /daemon\.gateway/, value: "127.0.0.1:0" },
      { key: "port", field: /daemon\.port/, value: 0 },
      { key: "tcp_pool", field: /daemon\.tcp_pool/, value: [0, 50000] },
    ];

    const fileEvidence = (file) => {
      if (!fs.existsSync(file)) return null;
      const { ino, mtimeNs } = fs.statSync(file, { bigint: true });
      return { ino, mtimeNs, digest: fileSha256(file) };
    };
    const snapshot = () => ({
      db: fileEvidence(scene.dbPath),
      companions: ["-journal", "-wal", "-shm"].map((suffix) => fileEvidence(scene.dbPath + suffix)),
      config: fileEvidence(scene.configPath),
      manifest: fileEvidence(manifest),
      ledger: fileEvidence(ledgerFile),
      ledgerHistory: fs.existsSync(stateDir)
        ? fs.readdirSync(stateDir).filter((name) => name.endsWith(".json")).sort()
        : [],
      backups: fs.existsSync(backups) ? { entries: fs.readdirSync(backups).sort(), files: treeDigestMap(backups) } : null,
    });
    const checkRejected = (packageExtract, packageArchive, { key, field }) => {
      const before = snapshot();
      for (const args of [["--dry-run"], []]) {
        const result = runUpgrade(packageExtract, packageArchive, scene, args);
        const output = combinedOutput(result);
        const label = key + " " + (args.length ? "--dry-run" : "--archive");
        assert.equal(result.status, ENGINE.EXIT_REJECTED, label + ": " + output);
        assert.match(output, field, label);
        assert.match(output, /non-zero/, label);
        assert.match(output, /between 1 and 65535/, label);
        assert.deepEqual(snapshot(), before, label + ": source, ledger and backups preserved");
      }
    };

    const checkSource = () => {
      for (const invalid of invalidPorts) {
        const pattern = new RegExp("^" + invalid.key + " = .*$", "m");
        assert.match(sourceConfig, pattern);
        const value = JSON.stringify(invalid.value);
        fs.writeFileSync(scene.configPath, sourceConfig.replace(pattern, invalid.key + " = " + value));
        checkRejected(extract, archive, invalid);
      }
      fs.writeFileSync(scene.configPath, sourceConfig);
    };

    assert.ok(!fs.existsSync(ledgerFile) && !fs.existsSync(backups), "a new scene has no upgrade evidence");
    checkSource();
    for (const invalid of invalidPorts) {
      const label = "zero-" + invalid.key;
      const successor = buildSuccessorPackage(scene.work, label, {
        version: "0.2.0",
        fromVersions: [WORKSPACE_VERSION],
        schemaFrom: 1,
        schemaTo: 1,
        plan: [],
        transform: { set: { ["daemon." + invalid.key]: invalid.value } },
        expectRootKeys: ["daemon"],
      });
      const successorExtract = extractArchive(successor, path.join(scene.work, "extract-" + label));
      checkRejected(successorExtract, successor, invalid);
    }

    const completed = runUpgrade(extract, archive, scene);
    assert.equal(completed.status, ENGINE.EXIT_OK, combinedOutput(completed));
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "completed");
    assert.ok(fs.existsSync(path.join(ledger.backup_dir, "home", "data", "nexcab.sqlite")));
    checkSource();
  });
});


test("preflight rejects a downgrade without changing anything", async () => {
  await withScene("reject-downgrade", "0.2.0", async (scene) => {
    const dbBefore = fileSha256(scene.dbPath);
    // B is an OLDER version than the installed A -> downgrade refusal.
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    const result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_REJECTED, `downgrade exit ${result.status}: ${result.stderr}\n${result.stdout}`);
    assert.equal(fileSha256(scene.dbPath), dbBefore, "database untouched by a refused downgrade");
    assert.equal(fs.existsSync(path.join(scene.prefix, "backups")), false, "no backup created");
    // The original installation still works.
    const version = run(path.join(scene.installDir, "bin", "nexcab"), ["--version"], { env: { ...process.env, HOME: scene.homeRoot } });
    assert.equal(version.status, 0, "original installation still functional");
  });
});


test("preflight rejects a wrong external digest", async () => {
  await withScene("reject-digest", "0.1.0", async (scene) => {
    const dbBefore = fileSha256(scene.dbPath);
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    // A wrong --expected-sha256 must be refused before anything is written.
    const result = run(path.join(bExtract, "bin", "nexcab"), [
      "update",
      "--archive", bArchive,
      "--expected-sha256", "0".repeat(64),
      "--prefix", scene.prefix,
      "--home", scene.home,
      "--no-service",
      "--json",
    ], { env: { ...process.env, HOME: scene.homeRoot } });
    assert.equal(result.status, ENGINE.EXIT_REJECTED, `wrong-digest exit ${result.status}: ${result.stderr}\n${result.stdout}`);
    assert.equal(fileSha256(scene.dbPath), dbBefore, "database untouched by a refused digest");
  });
});


test("preflight rejects a tampered archive", async () => {
  await withScene("reject-tampered", "0.1.0", async (scene) => {
    const dbBefore = fileSha256(scene.dbPath);
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    // Flip a byte near the end of the archive; the external digest no longer
    // matches and the in-package verification must also fail.
    const bytes = fs.readFileSync(bArchive);
    const flipped = Buffer.from(bytes);
    flipped[flipped.length - 100] ^= 0xff;
    const tampered = path.join(scene.work, "tampered.tar.gz");
    fs.writeFileSync(tampered, flipped);

    const result = run(path.join(bExtract, "bin", "nexcab"), [
      "update",
      "--archive", tampered,
      "--expected-sha256", fileSha256(tampered), // digest of the tampered bytes: in-package check must still fail
      "--prefix", scene.prefix,
      "--home", scene.home,
      "--no-service",
      "--json",
    ], { env: { ...process.env, HOME: scene.homeRoot } });
    assert.notEqual(result.status, ENGINE.EXIT_OK, "tampered archive was accepted");
    assert.ok(result.status === ENGINE.EXIT_REJECTED || result.status === ENGINE.EXIT_INTERNAL, `unexpected exit ${result.status}`);
    assert.equal(fileSha256(scene.dbPath), dbBefore, "database untouched by a refused tampered archive");
  });
});


test("preflight rejects an unknown or corrupt database", async () => {
  await withScene("reject-corrupt-db", "0.1.0", async (scene) => {
    // Corrupt the live database so the preflight cannot read a known schema.
    fs.writeFileSync(scene.dbPath, Buffer.from("this is not a sqlite database at all"));
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));

    const result = runUpgrade(bExtract, bArchive, scene);
    assert.equal(result.status, ENGINE.EXIT_REJECTED, `corrupt-db exit ${result.status}: ${result.stderr}\n${result.stdout}`);
  });
});

test("preflight preserves legacy DELETE databases and WAL databases with incompatible v1 tables", async () => {
  await withScene("reject-db-format", "0.1.0", async (scene) => {
    const archive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
    const original = fs.readFileSync(scene.dbPath);
    const manifest = path.join(scene.installDir, "manifest.json");
    const installed = fileSha256(manifest);
    for (const { label, sql, version, problem } of [
      {
        label: "legacy DELETE",
        sql: "PRAGMA journal_mode = DELETE",
        version: 1,
        problem: /WAL|journal mode/i,
      },
      {
        label: "missing mapping grant",
        sql: "ALTER TABLE tcp_mappings DROP COLUMN grant_id",
        version: 2,
        problem: /TCP mapping.*(contract|grant)/i,
      },
      {
        label: "extra peer column",
        sql: "ALTER TABLE peers ADD COLUMN extra TEXT",
        version: 2,
        problem: /complete schema v1 contract is invalid/,
      },
    ]) {
      fs.writeFileSync(scene.dbPath, original);
      withDatabase(scene.dbPath, {}, (db) => db.exec(sql));
      const header = ENGINE.dbInfo(scene.dbPath);
      assert.deepEqual([header.write_version, header.read_version], [version, version], label);
      assert.equal(header.user_version, 1, label + ": source still claims schema v1");
      const before = fileSha256(scene.dbPath);
      const result = runUpgrade(extract, archive, scene, ["--dry-run"]);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, label + ": " + combinedOutput(result));
      assert.match(combinedOutput(result), problem);
      assert.equal(fileSha256(scene.dbPath), before, label + ": source database preserved");
      assert.equal(fileSha256(manifest), installed, label + ": installation preserved");
      for (const suffix of ["-journal", "-wal", "-shm"]) {
        assert.ok(!fs.existsSync(scene.dbPath + suffix), label + ": preflight left no companion");
      }
    }
  });
});


test("preflight rejects malformed local alias data or indexes before touching the source", async () => {
  await withScene("reject-alias-state", "0.1.0", async (scene) => {
    const archive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
    const original = fs.readFileSync(scene.dbPath);
    const installed = fileSha256(path.join(scene.installDir, "manifest.json"));
    for (const [label, sql] of [
      ["missing table", "DROP TABLE local_aliases"],
      ["wrong index", "DROP INDEX local_aliases_alias_unique; CREATE INDEX local_aliases_alias_unique ON local_aliases(alias)"],
      ["invalid name", "UPDATE local_aliases SET alias = '127.0.0.1'"],
      ["invalid target", "UPDATE local_aliases SET node_id = 'unfinished'"],
    ]) {
      fs.writeFileSync(scene.dbPath, original);
      withDatabase(scene.dbPath, {}, (db) => db.exec(sql));
      const before = fileSha256(scene.dbPath);
      const result = runUpgrade(extract, archive, scene, ["--dry-run"]);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, label + ": " + combinedOutput(result));
      assert.equal(fileSha256(scene.dbPath), before, label + ": the source was modified");
      assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), installed);
    }
  });
});

test("preflight rejects backup destinations under protected paths and keeps default backups", async () => {
  await withScene("backup-path", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const dbBefore = fileSha256(scene.dbPath);
    const badDirs = [
      path.join(scene.prefix, "lib", "nexcab", "backups", "x"),
      path.join(scene.prefix, "lib", ".nexcab-upgrade-program-fixed"),
      path.join(scene.prefix, "lib", "nexcab.old-fixed", "backups"),
      path.join(scene.home, "backups", "x"),
      path.join(scene.prefix, "lib", "nexcab-upgrade-state", "backups"),
    ];
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    for (const badDir of badDirs) {
      const result = runUpgrade(bExtract, bArchive, scene, ["--backup-dir", badDir]);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `backup dir ${badDir} must be rejected: ${combinedOutput(result)}`);
      assert.match(combinedOutput(result), /backup/i);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `rejected backup path ${badDir} must not modify the database`);
      assert.ok(!fs.existsSync(stateFile), "rejection must not publish a failed ledger");
    }
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `normal upgrade failed: ${combinedOutput(upgrade)}`);
    const ledger = readLedger(scene);
    const backupDir = ledger && ledger.backup_dir;
    assert.ok(
      backupDir && backupDir.startsWith(path.join(scene.prefix, "backups", "nexcab-")),
      `default backup lives under prefix/backups: ${backupDir}`,
    );
    assert.ok(fs.existsSync(path.join(backupDir, "metadata.json")), "default backup metadata retained");
    assert.ok(fs.existsSync(path.join(backupDir, "home", "data", "nexcab.sqlite")), "default backup database retained");
    assert.ok(fs.existsSync(path.join(backupDir, "program", "bin", "nexcabd")), "default backup program retained");
    assert.equal(fs.readdirSync(path.join(scene.prefix, "backups")).filter((n) => n.startsWith("nexcab-")).length, 1);
  });
});


test("preflight rejects a package built for the wrong platform without changing anything", async () => {
  await withScene("wrong-platform", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const tampered = repackWithManifestMutation(scene.work, bArchive, (manifest) => {
      manifest.platform = "windows";
    });
    const dbBefore = fileSha256(scene.dbPath);
    const result = run(path.join(bExtract, "bin", "nexcab"), [
      "update",
      "--archive", tampered,
      "--expected-sha256", fileSha256(tampered),
      "--prefix", scene.prefix,
      "--home", scene.home,
      "--no-service",
      "--json",
    ], { env: { ...process.env, HOME: scene.homeRoot } });
    assert.equal(result.status, ENGINE.EXIT_REJECTED, `wrong-platform exit ${result.status}: ${combinedOutput(result)}`);
    assert.match(combinedOutput(result), /platform/i);
    assert.equal(fileSha256(scene.dbPath), dbBefore, "database untouched by wrong-platform rejection");
  });
});


// The native volume arithmetic has direct tests in maintenance/preflight/space.rs.
test("backup truncation or lost directory mode is rejected by new-root restore", async () => {
  await withScene("backup-damaged", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const ledger = readLedger(scene);
    const backupDir = ledger.backup_dir;
    const dbBefore = fileSha256(scene.dbPath);
    const restore = (label) => {
      const targetPrefix = path.join(scene.homeRoot, `restore-prefix-${label}`);
      const targetHome = path.join(scene.homeRoot, `restore-home-${label}`);
      const result = runUpgradeTool(
        bExtract,
        ["--restore", backupDir, "--prefix", scene.prefix, "--home", scene.home, "--restore-prefix", targetPrefix, "--restore-home", targetHome, "--json"],
        scene,
      );
      assert.ok(!fs.existsSync(targetPrefix) && !fs.existsSync(targetHome), `${label}: no target created`);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `${label}: current database untouched`);
      return result;
    };

    // Lost directory mode (0755 instead of 0700).
    fs.chmodSync(backupDir, 0o755);
    let result = restore("mode");
    assert.equal(result.status, ENGINE.EXIT_REJECTED, `backup mode loss must be rejected: ${combinedOutput(result)}`);
    assert.match(combinedOutput(result), /0700/);
    fs.chmodSync(backupDir, 0o700);

    // Truncated backup file (config copy) -> digest/size verification fails.
    const configCopy = path.join(backupDir, "home", "config.toml");
    fs.truncateSync(configCopy, 5);
    result = restore("truncated");
    assert.equal(result.status, ENGINE.EXIT_REJECTED, `truncated backup must be rejected: ${combinedOutput(result)}`);
    assert.match(combinedOutput(result), /failed verification/i);
  });
});


test("an existing backup directory is never overwritten, deleted or rebuilt", async () => {
  await withScene("backup-existing", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const marker = path.join(backupDir, "preserved-marker");
    fs.writeFileSync(marker, "preserved\n", { mode: 0o600 });
    const before = treeDigestMap(backupDir);
    const metadataBefore = fs.readFileSync(path.join(backupDir, "metadata.json"));
    const ledgerBytes = fs.readFileSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json"));

    // A new upgrade targeting the existing backup directory is rejected
    // before any write; the existing backup is never deleted or rewritten.
    const second = runUpgrade(bExtract, bArchive, scene, ["--backup-dir", backupDir, "--dry-run"]);
    assert.equal(second.status, ENGINE.EXIT_REJECTED, `existing backup target must be rejected: ${combinedOutput(second)}`);
    assert.match(combinedOutput(second), /backup directory already exists|backup-not-present/i);
    assert.deepEqual(treeDigestMap(backupDir), before, "existing backup tree is untouched");
    assert.equal(fs.readFileSync(path.join(backupDir, "metadata.json")).equals(metadataBefore), true, "backup metadata is unchanged");
    assert.equal(
      fs.readFileSync(path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json")).equals(ledgerBytes),
      true,
      "the existing completed ledger is unchanged",
    );
    assert.ok(fs.existsSync(marker), "existing backup directory was not deleted");
  });
});

test("two independent prefixes sharing one custom backup directory allow only one exclusive creator", async () => {
  const sceneA = await setupScene("backup-race-a", WORKSPACE_VERSION);
  let sceneB = null;
  let childA = null;
  let childB = null;
  try {
    sceneB = await setupScene("backup-race-b", WORKSPACE_VERSION, {
      excludedPorts: [sceneA.nodePort, sceneA.gatewayPort],
    });
    const bArchive = buildLinuxPackage(path.join(sceneA.work, "dist-b"), WORKSPACE_VERSION);
    const archiveDigest = fileSha256(bArchive);
    const backupParent = path.join(sceneA.work, "shared-backup-parent");
    fs.mkdirSync(backupParent, { recursive: true, mode: 0o700 });
    const backupTarget = path.join(backupParent, "shared-backup");
    const readyDir = path.join(sceneA.work, "race-ready");
    fs.mkdirSync(readyDir, { recursive: true, mode: 0o700 });
    const spawnRacer = (scene, readyId) => {
      const args = [
        "--archive", bArchive,
        "--expected-sha256", archiveDigest,
        "--prefix", scene.prefix,
        "--home", scene.home,
        "--no-service",
        "--backup-dir", backupTarget,
        "--json",
      ];
      const child = spawnNative(args, {
        env: {
          ...process.env,
          HOME: scene.homeRoot,
          NEXCAB_FIXTURE_POINT: "before-backup-create",
          RACE_READY_DIR: readyDir,
          RACE_ID: readyId,
        },
        stdio: ["ignore", "pipe", "pipe"],
        detached: true,
      });
      let output = "";
      child.stdout.on("data", (chunk) => { output += chunk.toString(); });
      child.stderr.on("data", (chunk) => { output += chunk.toString(); });
      return { child, output: () => output };
    };
    const racerA = spawnRacer(sceneA, "a");
    const racerB = spawnRacer(sceneB, "b");
    childA = racerA.child;
    childB = racerB.child;
    const [exitA, exitB] = await Promise.all([
      waitChildExit(childA, 90000),
      waitChildExit(childB, 90000),
    ]);
    childA = null;
    childB = null;
    const statuses = [exitA.code, exitB.code].sort((a, b) => a - b);
    assert.deepEqual(
      statuses,
      [0, ENGINE.EXIT_REJECTED],
      `exactly one racer must succeed and the other be rejected; A=${exitA.code} (${racerA.output()}), B=${exitB.code} (${racerB.output()})`,
    );
    const winner = exitA.code === 0 ? { scene: sceneA, output: racerA.output() } : { scene: sceneB, output: racerB.output() };
    const loser = exitA.code === 0 ? { scene: sceneB, output: racerB.output() } : { scene: sceneA, output: racerA.output() };
    assert.match(loser.output, /backup directory already exists|refusing to overwrite/i, "loser reports existing backup directory refusal");
    const winnerLedger = readLedger(winner.scene);
    assert.equal(winnerLedger.phase, "completed", "winner upgrade completed using the custom backup directory");
    assert.equal(winnerLedger.backup_dir && path.resolve(winnerLedger.backup_dir), path.resolve(backupTarget));
    const loserLedger = readLedger(loser.scene);
    assert.ok(loserLedger && loserLedger.phase !== "completed", "loser did not record a completed backup operation");
    const owner = JSON.parse(fs.readFileSync(path.join(backupTarget, ".backup-owner.json"), "utf8"));
    const metadata = JSON.parse(fs.readFileSync(path.join(backupTarget, "metadata.json"), "utf8"));
    assert.equal(owner.opid, winnerLedger.opid, "backup ownership marker belongs to the winning operation");
    assert.equal(metadata.opid, winnerLedger.opid, "backup metadata belongs to the winning operation");
    assert.notEqual(owner.opid, loserLedger.opid, "loser did not overwrite the ownership marker");
    assert.equal((fs.statSync(backupTarget).mode & 0o7777), 0o700, "backup directory mode remains 0700");
    assert.equal(fileSha256(path.join(backupTarget, "home", "data", "nexcab.sqlite")), metadata.files.find((entry) => entry.path === "home/data/nexcab.sqlite").sha256, "backup database matches winning metadata");
  } finally {
    killProcessGroup(childA);
    killProcessGroup(childB);
    fs.rmSync(sceneA.work, { recursive: true, force: true });
    if (sceneB) fs.rmSync(sceneB.work, { recursive: true, force: true });
  }
});
