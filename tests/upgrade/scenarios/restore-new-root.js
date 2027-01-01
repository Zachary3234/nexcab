"use strict";

// restore-new-root domain tests for the NexCab upgrade tool. Run through tests/upgrade/test-upgrade.js.

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { withDatabase } = require("../fixtures/database.cjs");

const {
  ENGINE,
  WORKSPACE_VERSION,
  fileSha256,
  parseShellCommand,
  run,
  dbSnapshot,
  startDaemon,
  waitForStatus,
  runInstalledCli,
  stopDaemon,
  buildLinuxPackage,
  extractArchive,
  runUpgrade,
  buildSuccessorPackage,
  CRASH_SUCCESSOR_SPEC,
  readLedger,
  parseUpgradeJson,
  combinedOutput,
  runUpgradeTool,
  withScene,
  spawnNative,
  waitFor,
  waitChildExit,
  killProcessGroup,
  releaseStubLockHolder,
  stubVerificationDaemon,
  STUB_RESTORE_DAEMON_CLEAN,
  STUB_RESTORE_DAEMON_STUCK,
} = require("../fixtures/scene.cjs");

function preservedState(f) {
  const entries = fs.readdirSync(f.base);
  const tempPrefix = entries.find((name) => name.startsWith("prefix-new.nexcab-restore-"));
  const tempHome = entries.find((name) => name.startsWith("home-new.nexcab-restore-"));
  let marker = null;
  const tempHomePath = tempHome ? path.join(f.base, tempHome) : null;
  const markerPath = tempHomePath ? path.join(tempHomePath, ".restore-manual.json") : null;
  if (markerPath && fs.existsSync(markerPath)) {
    marker = JSON.parse(fs.readFileSync(markerPath, "utf8"));
  }
  return {
    tempPrefix: tempPrefix ? path.join(f.base, tempPrefix) : null,
    tempHome: tempHomePath,
    marker,
  };
}

function restoreRuntimes(f) {
  return fs.readdirSync(f.runtimeRoot)
    .filter((name) => name.startsWith("nx-rest-"))
    .map((name) => path.join(f.runtimeRoot, name));
}

// Use an actual v1 backup and leave its owner, database, identity, file set
// and permission binding intact. Substitute just the executable contents so
// the real restore can observe both verification and shutdown outcomes.
function withRestoreVerification(label, daemonScript, identityMatches, callback) {
  return withScene(label, WORKSPACE_VERSION, async (scene) => {
    const archive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(extract, archive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `cannot create restore backup: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const manifest = path.join(backupDir, "metadata.json");
    const metadata = JSON.parse(fs.readFileSync(manifest, "utf8"));
    const nodeId = identityMatches ? metadata.node_id : "fixture-other-node";
    const cli = `#!/bin/bash
if [ "$1" = status ]; then
  (: </dev/tcp/127.0.0.1/${scene.gatewayPort}) 2>/dev/null || exit 1
  printf '%s\\n' ${JSON.stringify(`software_version: ${metadata.source_version}`)} ${JSON.stringify(`node_id: ${nodeId}`)} "schema_version: 1"
fi
exit 0
`;
    for (const [name, contents] of [
      ["program/bin/nexcabd", daemonScript],
      ["program/bin/nexcab", cli],
    ]) {
      const executable = path.join(backupDir, name);
      const record = metadata.files.find((file) => file.path === name);
      assert.ok(record, `the real backup lists ${name}`);
      fs.writeFileSync(executable, contents);
      record.size = fs.statSync(executable).size;
      record.sha256 = fileSha256(executable);
    }
    fs.writeFileSync(manifest, `${JSON.stringify(metadata, null, 2)}\n`);

    const newPrefix = path.join(scene.homeRoot, "prefix-new");
    const newHome = path.join(scene.homeRoot, "home-new");
    const runtimeRoot = path.join(scene.work, "restore-runtime");
    fs.mkdirSync(runtimeRoot, { mode: 0o700 });
    const fixture = {
      base: scene.homeRoot,
      scene,
      extract,
      newPrefix,
      newHome,
      newProgramDir: path.join(newPrefix, "lib", "nexcab"),
      currentDigest: fileSha256(scene.dbPath),
      runtimeRoot,
      args: [
        "--restore", backupDir,
        "--prefix", scene.prefix,
        "--home", scene.home,
        "--restore-prefix", newPrefix,
        "--restore-home", newHome,
        "--json",
      ],
    };
    try {
      await callback(fixture);
    } finally {
      for (const name of fs.readdirSync(scene.homeRoot)) {
        if (name === "home-new" || name.startsWith("home-new.nexcab-restore-")) {
          releaseStubLockHolder(path.join(scene.homeRoot, name));
        }
      }
    }
  });
}

function runRestore(f) {
  return runUpgradeTool(f.extract, f.args, f.scene, { TMPDIR: f.runtimeRoot });
}

async function interruptRestoration(f, afterHomePublished) {
  const ready = path.join(f.base, "restore-home-published");
  const resume = path.join(f.base, "resume-restore");
  const child = spawnNative(f.args, {
    env: {
      ...process.env,
      HOME: f.scene.homeRoot,
      TMPDIR: f.runtimeRoot,
      NEXCAB_FIXTURE_POINT: "restore-home-published",
      ...(afterHomePublished && { TEST_FIXTURE_READY: ready, TEST_FIXTURE_CONTINUE: resume }),
    },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
  child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
  const closed = new Promise((resolve) => child.once("close", (status, signal) => {
    resolve({ status, signal, stdout, stderr });
  }));
  try {
    if (afterHomePublished) {
      await waitFor(
        () => fs.existsSync(ready) || child.exitCode !== null || child.signalCode !== null,
        60000,
        "restore did not reach the home publication barrier",
      );
      assert.ok(fs.existsSync(ready), `restore exited before publishing the home: ${stdout}\n${stderr}`);
      afterHomePublished();
      fs.writeFileSync(resume, "continue\n");
    }
    await waitChildExit(child, 60000);
    return await closed;
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      killProcessGroup(child);
      await waitChildExit(child, 5000);
    }
  }
}

test("restore requires both fresh isolated-root targets and rejects in-place or overlapping requests", async () => {
  await withScene("restore-targets", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const dbBefore = fileSha256(scene.dbPath);
    const programBefore = fileSha256(path.join(scene.installDir, "manifest.json"));

    const freshPrefix = path.join(scene.homeRoot, "restore-prefix");
    const freshHome = path.join(scene.homeRoot, "restore-home");
    const variants = [
      ["no targets", ["--restore", backupDir]],
      ["only prefix", ["--restore", backupDir, "--restore-prefix", freshPrefix]],
      ["only home", ["--restore", backupDir, "--restore-home", freshHome]],
      ["blank prefix", ["--restore", backupDir, "--restore-prefix", "   ", "--restore-home", freshHome]],
      ["blank home", ["--restore", backupDir, "--restore-prefix", freshPrefix, "--restore-home", "   "]],
      ["overlapping targets", ["--restore", backupDir, "--restore-prefix", freshPrefix, "--restore-home", path.join(freshPrefix, "nested")]],
      ["target is current prefix", ["--restore", backupDir, "--restore-prefix", scene.prefix, "--restore-home", freshHome]],
    ];
    for (const [label, args] of variants) {
      const result = runUpgradeTool(bExtract, [...args, "--prefix", scene.prefix, "--home", scene.home, "--json"], scene);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `${label}: expected exit 2, got ${result.status}: ${combinedOutput(result)}`);
      assert.match(combinedOutput(result), /restore-prefix|restore-home|already exists|overlap/i, `${label}: guidance`);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `${label}: current database untouched`);
      assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), programBefore, `${label}: current program untouched`);
      assert.ok(!fs.existsSync(freshPrefix) && !fs.existsSync(freshHome), `${label}: no restore targets created`);
    }
  });
});

test("restore CLI builds an isolated new root and preserves the current installation", async () => {
  await withScene("restore-newroot-cli", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const backupDb = path.join(backupDir, "home", "data", "nexcab.sqlite");
    const newPrefix = path.join(scene.homeRoot, "restore-prefix");
    const newHome = path.join(scene.homeRoot, "restore-home");
    const dbBefore = fileSha256(scene.dbPath);
    const configBefore = fileSha256(scene.configPath);
    const programBefore = fileSha256(path.join(scene.installDir, "manifest.json"));
    const extraBackupService = path.join(backupDir, "home", "services", "unlisted-service.toml");
    fs.mkdirSync(path.dirname(extraBackupService), { recursive: true, mode: 0o700 });
    fs.writeFileSync(extraBackupService, "# unlisted extra backup file\n", { mode: 0o600 });
    const systemctlLog = path.join(scene.work, "systemctl.log");
    const stubDir = path.join(scene.work, "stub");
    fs.mkdirSync(stubDir, { recursive: true });
    fs.writeFileSync(path.join(stubDir, "systemctl"), `#!/bin/sh\nprintf '%s\\n' "$*" >> ${JSON.stringify(systemctlLog)}\nexit 0\n`, { mode: 0o755 });
    const result = runUpgradeTool(
      bExtract,
      [
        "--restore", backupDir,
        "--prefix", scene.prefix,
        "--home", scene.home,
        "--restore-prefix", newPrefix,
        "--restore-home", newHome,
        "--json",
      ],
      scene,
      { PATH: `${stubDir}:${process.env.PATH}` },
    );
    assert.equal(result.status, ENGINE.EXIT_OK, `new-root restore failed: ${combinedOutput(result)}`);
    assert.equal(fileSha256(scene.dbPath), dbBefore, "current database untouched");
    assert.equal(fileSha256(scene.configPath), configBefore, "current config untouched");
    assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), programBefore, "current program untouched");
    assert.ok(fs.existsSync(path.join(newPrefix, "lib", "nexcab", "bin", "nexcab")), "new program installed");
    assert.ok(fs.existsSync(path.join(newHome, "data", "nexcab.sqlite")), "new database present");
    const restored = dbSnapshot(path.join(newHome, "data", "nexcab.sqlite"));
    const backupState = dbSnapshot(backupDb);
    assert.equal(restored.node_id, backupState.node_id, "new root holds the backup identity");
    const withoutPublication = (tables) =>
      Object.fromEntries(Object.entries(tables).filter(([name]) => name !== "local_directory_publications"));
    assert.deepEqual(
      withoutPublication(restored.tables),
      withoutPublication(backupState.tables),
      "new root preserves the backup business state",
    );
    const restoredProgram = path.join(newPrefix, "lib", "nexcab");
    const instance = startDaemon(restoredProgram, newHome, scene.runtimeDir);
    try {
      const ready = await waitForStatus(restoredProgram, scene.runtimeDir);
      assert.equal(ready.status, 0, ready.stderr);
      const lookup = runInstalledCli(restoredProgram, scene.runtimeDir, ["node", "alias", "edge.lan"]);
      assert.equal(lookup.status, 0, lookup.stderr);
      assert.equal(lookup.stdout.trim(), "alias: Edge.Lan node_id: " + "ab".repeat(32));
      const clear = runInstalledCli(restoredProgram, scene.runtimeDir, ["node", "alias", "Edge.Lan", "--clear"]);
      assert.equal(clear.status, 0, clear.stderr);
      assert.equal(clear.stdout.trim(), "alias removed: Edge.Lan");
    } finally {
      await stopDaemon(instance, path.join(newHome, "data", "nexcab.lock"));
    }
    assert.equal(fileSha256(scene.dbPath), dbBefore, "restored alias writes are isolated");
    assert.deepEqual(dbSnapshot(backupDb), backupState, "the backup is unchanged");
    const record = fs.readFileSync(path.join(restoredProgram, ".nexcab-install.env"), "utf8");
    assert.match(record, new RegExp(`NEXCAB_HOME='${newHome.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}'`));
    assert.ok(fs.existsSync(backupDir), "backup preserved");
    assert.ok(!fs.existsSync(path.join(newHome, "services", "unlisted-service.toml")), "unlisted extra backup file is not copied into the restored root");
    assert.ok(fs.existsSync(extraBackupService), "unlisted backup file remains untouched in the backup");
    assert.equal(fs.existsSync(systemctlLog) ? fs.readFileSync(systemctlLog, "utf8") : "", "", "no real user service control during new-root restore");
  });
});

test("restore rejects tampered backup evidence and leaves the current installation untouched", async () => {
  await withScene("restore-evidence-tamper", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const metadataPath = path.join(backupDir, "metadata.json");
    const originalMetadata = fs.readFileSync(metadataPath, "utf8");
    const ownerPath = path.join(backupDir, ".backup-owner.json");
    const originalOwner = fs.readFileSync(ownerPath, "utf8");
    const dbBefore = fileSha256(scene.dbPath);
    const restore = (label, problem) => {
      const newPrefix = path.join(scene.homeRoot, `restore-prefix-${label}`);
      const newHome = path.join(scene.homeRoot, `restore-home-${label}`);
      const result = runUpgradeTool(
        bExtract,
        ["--restore", backupDir, "--prefix", scene.prefix, "--home", scene.home, "--restore-prefix", newPrefix, "--restore-home", newHome, "--json"],
        scene,
      );
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `${label}: expected exit 2, got ${result.status}: ${combinedOutput(result)}`);
      if (problem) assert.match(combinedOutput(result), problem);
      assert.ok(!fs.existsSync(newPrefix) && !fs.existsSync(newHome), `${label}: no restore target created`);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `${label}: current database untouched`);
      fs.writeFileSync(metadataPath, originalMetadata, { mode: 0o600 });
      fs.writeFileSync(ownerPath, originalOwner, { mode: 0o600 });
    };
    const metadata = JSON.parse(originalMetadata);
    metadata.db_mode = metadata.db_mode === "0600" ? "0644" : "0600";
    fs.writeFileSync(metadataPath, `${JSON.stringify(metadata, null, 2)}\n`, { mode: 0o600 });
    restore("metadata-mode");
    const owner = JSON.parse(originalOwner);
    owner.opid = "another-operation";
    fs.writeFileSync(ownerPath, `${JSON.stringify(owner, null, 2)}\n`, { mode: 0o600 });
    restore("owner-mismatch");
    const schemaMetadata = JSON.parse(originalMetadata);
    const schemaEntry = schemaMetadata.files.find((entry) => entry.path === "home/data/nexcab.sqlite");
    assert.ok(schemaEntry);
    const databasePath = path.join(backupDir, schemaEntry.path);
    const originalDatabase = fs.readFileSync(databasePath);
    withDatabase(databasePath, {}, (db) => db.exec("ALTER TABLE peers ADD COLUMN extra TEXT"));
    const changedDatabase = fileSha256(databasePath);
    schemaEntry.size = fs.statSync(databasePath).size;
    schemaEntry.sha256 = changedDatabase;
    fs.writeFileSync(metadataPath, JSON.stringify(schemaMetadata, null, 2) + "\n", { mode: 0o600 });
    restore("v1-schema", /complete schema v1 contract is invalid/);
    assert.equal(fileSha256(databasePath), changedDatabase, "the rejected backup database is preserved");
    fs.writeFileSync(databasePath, originalDatabase);
    fs.appendFileSync(path.join(backupDir, "home", "config.toml"), "\n# tampered\n");
    restore("file-digest");
  });
});


test("restore rejects zero listener ports in a complete backup before creating temporary roots", async () => {
  await withScene("restore-invalid-listener", WORKSPACE_VERSION, async (scene) => {
    const archive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const extract = extractArchive(archive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(extract, archive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, combinedOutput(upgrade));
    const backup = readLedger(scene).backup_dir;
    const manifest = path.join(backup, "metadata.json");
    const config = path.join(backup, "home", "config.toml");
    const metadata = JSON.parse(fs.readFileSync(manifest, "utf8"));
    const entry = metadata.files.find((file) => file.path === "home/config.toml");
    assert.ok(entry);
    const parent = path.join(scene.work, "restore-targets");
    fs.mkdirSync(parent, { mode: 0o700 });
    const args = ["--restore", backup, "--prefix", scene.prefix, "--home", scene.home,
      "--restore-prefix", path.join(parent, "prefix"), "--restore-home", path.join(parent, "home"), "--json"];
    const ledger = readLedger(scene);
    const source = [scene.dbPath, scene.configPath, path.join(backup, "home", "data", "nexcab.sqlite")];
    const before = source.map((file) => fileSha256(file));
    for (const [key, value] of [["port", 0], ["gateway", "[::1]:0"], ["tcp_pool", [1, 0]]]) {
      // Model an older backup with a valid file list, digest and permission binding.
      fs.writeFileSync(config, "[daemon]\n" + key + " = " + JSON.stringify(value) + "\n");
      entry.size = fs.statSync(config).size;
      entry.sha256 = fileSha256(config);
      fs.writeFileSync(manifest, JSON.stringify(metadata, null, 2) + "\n");
      const digest = fileSha256(manifest);
      const result = runUpgradeTool(extract, args, scene);
      const output = combinedOutput(result);
      assert.equal(result.status, ENGINE.EXIT_REJECTED, output);
      assert.ok(output.includes("daemon." + key), output);
      assert.match(output, /non-zero/);
      assert.deepEqual(fs.readdirSync(parent), [], "no temporary or published roots");
      assert.deepEqual(source.map((file) => fileSha256(file)), before);
      assert.deepEqual(readLedger(scene), ledger);
      assert.equal(fileSha256(config), entry.sha256);
      assert.equal(fileSha256(manifest), digest);
    }
  });
});

test("restore-to-new-root confirms the verification daemon stop before reporting success", async () => {
  await withRestoreVerification("restore-newroot-confirmed", STUB_RESTORE_DAEMON_CLEAN, true, (f) => {
    const result = runRestore(f);
    assert.equal(result.status, ENGINE.EXIT_OK, `the confirmed stop completes the new-root restore: ${combinedOutput(result)}`);
    assert.equal(fileSha256(f.scene.dbPath), f.currentDigest, "the current database is untouched");
    const record = fs.readFileSync(path.join(f.newProgramDir, ".nexcab-install.env"), "utf8");
    assert.ok(record.includes(f.newHome), "the install record points at the new home");
    const state = preservedState(f);
    assert.equal(state.marker, null, "no manual marker on success");
    assert.ok(!fs.existsSync(path.join(f.newHome, ".restore-manual.json")), "the published home has no manual marker");
    assert.equal(state.tempHome, null, "temporary build was renamed into place");
    assert.deepEqual(restoreRuntimes(f), [], "verification runtime was cleaned on success");
  });
});

test("restore refuses publication when the verified daemon leaves a journal at shutdown", async () => {
  await withRestoreVerification("restore-journal", stubVerificationDaemon(null, false, true), true, (f) => {
    const result = runRestore(f);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, combinedOutput(result));
    assert.match(combinedOutput(result), /post-verification restored database.*companion/);
    const { marker, tempHome } = preservedState(f);
    assert.equal(marker.verified, false);
    assert.equal(marker.stop_confirmed, true);
    assert.equal(fs.readFileSync(path.join(tempHome, "data/nexcab.sqlite-journal"), "utf8"), "pending journal");
    assert.ok(!fs.existsSync(f.newHome) && !fs.existsSync(f.newPrefix));
    assert.equal(fileSha256(f.scene.dbPath), f.currentDigest);
  });
});

test("restore identifies the visible roots if synchronizing a parent fails after rename", async () => {
  for (const part of ["home", "prefix"]) {
    await withRestoreVerification("restore-sync-" + part, STUB_RESTORE_DAEMON_CLEAN, true, (f) => {
      const result = runUpgradeTool(f.extract, f.args, f.scene, {
        TMPDIR: f.runtimeRoot, NEXCAB_FIXTURE_POINT: "restore-" + part + "-sync",
      });
      assert.equal(result.status, ENGINE.EXIT_MANUAL, combinedOutput(result));
      const message = parseUpgradeJson(result.stdout).message;
      assert.match(message, /could not be synced/);
      const { tempHome, tempPrefix } = preservedState(f);
      assert.equal(tempHome, null);
      assert.equal(fs.existsSync(f.newPrefix), part === "prefix");
      const prefix = part === "prefix" ? f.newPrefix : tempPrefix;
      assert.ok(message.includes("targetHome=" + f.newHome));
      assert.ok(message.includes((part === "prefix" ? "targetPrefix=" : "tempPrefix=") + prefix));
      const pending = (root) => JSON.parse(fs.readFileSync(path.join(root, ".nexcab-restore-pending")));
      const marker = pending(f.newHome);
      assert.deepEqual(pending(prefix), marker);
      assert.equal(marker.target_home, f.newHome);
      assert.equal(marker.target_prefix, f.newPrefix);
      assert.ok(!message.includes(marker.temp_home));
      if (part === "prefix") assert.ok(!message.includes(marker.temp_prefix));
      assert.equal(fileSha256(f.scene.dbPath), f.currentDigest);
    });
  }
});

test("restore-to-new-root with an unconfirmed stop preserves the isolated build and exits 4", async () => {
  await withRestoreVerification("restore-newroot-stuck-verified", STUB_RESTORE_DAEMON_STUCK, true, (f) => {
    const startedAt = Date.now();
    const result = runRestore(f);
    const elapsed = Date.now() - startedAt;
    const output = combinedOutput(result);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `unconfirmed stop must exit 4: ${output}`);
    assert.match(output, /stop is not confirmed|instance lock: held/i);
    assert.match(output, /service may still be running/i);
    assert.ok(!fs.existsSync(f.newHome) && !fs.existsSync(f.newPrefix), "targets are not created under an unconfirmed stop");
    const state = preservedState(f);
    assert.ok(state.marker, "manual marker recorded in the preserved isolated build");
    assert.equal(state.marker.verified, true);
    assert.equal(state.marker.stop_confirmed, false);
    assert.equal(state.marker.new_home, state.tempHome);
    assert.equal(state.marker.lock_path, path.join(state.tempHome, "data", "nexcab.lock"));
    const runtimes = restoreRuntimes(f);
    assert.equal(runtimes.length, 1, `exactly one verification runtime directory was created, got: ${runtimes.join(", ")}`);
    assert.equal(state.marker.runtime_dir, runtimes[0]);
    assert.ok(fs.statSync(runtimes[0]).isDirectory(), "verification runtime preserved under an unconfirmed stop");
    assert.equal(fileSha256(f.scene.dbPath), f.currentDigest, "the current database is untouched");
    assert.ok(elapsed < 40000, `the bounded stop wait must stay bounded, took ${elapsed}ms`);
  });
});

test("restore-to-new-root verification failure exits 4 and preserves the isolated build for confirmed and unconfirmed stops", async () => {
  for (const [label, daemonScript, stopConfirmed] of [
    ["restore-newroot-failed-confirmed", STUB_RESTORE_DAEMON_CLEAN, true],
    ["restore-newroot-failed-stuck", STUB_RESTORE_DAEMON_STUCK, false],
  ]) {
    await withRestoreVerification(label, daemonScript, false, (f) => {
      const result = runRestore(f);
      const output = combinedOutput(result);
      assert.equal(result.status, ENGINE.EXIT_MANUAL, `${label}: verification failure must exit 4: ${output}`);
      assert.match(output, /did not verify/i, `${label}: refusal reason`);
      if (stopConfirmed) {
        assert.match(output, /confirmed stopped/i, `${label}: stop confirmed reporting`);
      } else {
        assert.match(output, /stop is not confirmed|service may still be running/i, `${label}: stop reporting`);
      }
      const state = preservedState(f);
      assert.ok(state.marker, `${label}: manual marker recorded`);
      assert.equal(state.marker.verified, false);
      assert.equal(state.marker.stop_confirmed, stopConfirmed);
      assert.ok(state.tempHome && state.tempPrefix, `${label}: isolated build preserved`);
      const runtimes = restoreRuntimes(f);
      assert.equal(runtimes.length, 1, `${label}: verification runtime created`);
      assert.ok(fs.statSync(runtimes[0]).isDirectory(), `${label}: verification runtime preserved on failure`);
      assert.equal(fileSha256(f.scene.dbPath), f.currentDigest, `${label}: current database untouched`);
    });
  }
});

test("restore-to-new-root refuses a concurrently appearing prefix target and preserves the pending home", async () => {
  await withRestoreVerification("restore-newroot-race-prefix", STUB_RESTORE_DAEMON_CLEAN, true, async (f) => {
    let concurrent;
    const result = await interruptRestoration(f, () => {
      fs.mkdirSync(f.newPrefix, { mode: 0o700 });
      concurrent = fs.statSync(f.newPrefix);
    });
    const report = parseUpgradeJson(result.stdout);
    const message = report?.message || combinedOutput(result);
    assert.equal(result.status, ENGINE.EXIT_MANUAL, `concurrent target must exit 4: ${message}`);
    assert.match(message, /EEXIST|atomic|preserved/i);
    const after = fs.statSync(f.newPrefix);
    assert.deepEqual([after.dev, after.ino], [concurrent.dev, concurrent.ino], "concurrently appearing target prefix was left untouched");
    assert.deepEqual(fs.readdirSync(f.newPrefix), [], "the concurrently created directory remains empty");
    assert.ok(fs.existsSync(f.newHome), "the published home was not moved again");
    const state = preservedState(f);
    assert.ok(state.tempPrefix && fs.existsSync(path.join(state.tempPrefix, ".nexcab-restore-pending")), "pending marker remains in the preserved prefix build");
    assert.ok(fs.existsSync(path.join(f.newHome, ".nexcab-restore-pending")), "pending marker remains in the published home");
    assert.ok(message.includes(f.newHome) && message.includes(state.tempPrefix), "both preserved paths are reported");
    assert.equal(fileSha256(f.scene.dbPath), f.currentDigest, "the current database is untouched");
    assert.equal(restoreRuntimes(f).length, 1, "verification runtime is preserved on failed publication");
  });
});

test("restore-to-new-root kill between the two atomic renames leaves identifiable pending markers", async () => {
  await withRestoreVerification("restore-newroot-kill-publish", STUB_RESTORE_DAEMON_CLEAN, true, async (f) => {
    const result = await interruptRestoration(f);
    assert.equal(result.signal, "SIGKILL", `restore process was not killed between the renames: status=${result.status} stderr=${result.stderr}`);
    assert.equal(result.status, null);
    assert.ok(fs.existsSync(f.newHome), "home rename completed before the kill");
    assert.ok(fs.existsSync(path.join(f.newHome, ".nexcab-restore-pending")), "published home carries the incomplete-publication pending marker");
    assert.ok(!fs.existsSync(f.newPrefix), "prefix target was not published");
    const state = preservedState(f);
    assert.ok(state.tempPrefix && fs.existsSync(path.join(state.tempPrefix, ".nexcab-restore-pending")), "unpublished prefix build carries the pending marker");
    assert.equal(state.tempHome, null, "home build was moved to the target before the kill");
    assert.equal(fileSha256(f.scene.dbPath), f.currentDigest, "the current database is untouched");
    assert.equal(restoreRuntimes(f).length, 1, "verification runtime is preserved on the interrupted publication");
  });
});

test("restore succeeds from a needs-manual current ledger without modifying it", async () => {
  await withScene("restore-from-needs-manual", WORKSPACE_VERSION, async (scene) => {
    const successorArchive = buildSuccessorPackage(scene.work, "restore-needs-manual", {
      ...CRASH_SUCCESSOR_SPEC, fromVersions: [WORKSPACE_VERSION],
    });
    const successorExtract = extractArchive(successorArchive, path.join(scene.work, "extract-successor"));
    const failed = runUpgrade(successorExtract, successorArchive, scene);
    assert.equal(failed.status, ENGINE.EXIT_MANUAL, `successor failure must create needs-manual scene: ${combinedOutput(failed)}`);
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const ledgerBefore = fs.readFileSync(stateFile);
    const ledger = JSON.parse(ledgerBefore.toString("utf8"));
    assert.equal(ledger.phase, "needs-manual");
    assert.ok(ledger.failure && /--restore\s/.test(ledger.failure.manual_path || ""));
    const manualPath = ledger.failure.manual_path || "";
    assert.match(manualPath, /without modifying or clearing the current ledger/i);
    const entry = "./bin/nexcab update --restore";
    const commandLine = manualPath.split("\n").find((line) => line.includes(entry));
    assert.ok(commandLine, `manual path includes the executable shell command line: ${manualPath}`);
    const shellCommand = commandLine.slice(commandLine.indexOf(entry));
    const shellArgs = parseShellCommand(shellCommand);
    const argValue = (flag) => {
      const index = shellArgs.indexOf(flag);
      assert.ok(index >= 0 && index + 1 < shellArgs.length, `manual command has ${flag}`);
      return shellArgs[index + 1];
    };
    const backupDir = ledger.backup_dir;
    assert.equal(path.resolve(argValue("--restore")), path.resolve(backupDir), "manual command names the recorded backup");
    assert.equal(path.resolve(argValue("--prefix")), path.resolve(scene.prefix), "manual command names the current prefix");
    assert.equal(path.resolve(argValue("--home")), path.resolve(scene.home), "manual command names the current home");
    const newPrefix = argValue("--restore-prefix");
    const newHome = argValue("--restore-home");
    for (const [flag, target] of [["--restore-prefix", newPrefix], ["--restore-home", newHome]]) {
      assert.ok(path.isAbsolute(target), `${flag} is an absolute path: ${target}`);
      assert.ok(!/[<>]/.test(target), `${flag} is a real path, not a placeholder: ${target}`);
      assert.ok(target.startsWith(scene.homeRoot + path.sep), `${flag} uses the suggested isolated root: ${target}`);
      assert.ok(!fs.existsSync(target), `${flag} target does not exist before restore: ${target}`);
    }
    const dbBefore = fileSha256(scene.dbPath);
    const configBefore = fileSha256(scene.configPath);
    const programBefore = fileSha256(path.join(scene.installDir, "manifest.json"));
    const restore = run("bash", ["-c", shellCommand], {
      cwd: successorExtract,
      env: { ...process.env, HOME: scene.homeRoot },
    });
    assert.equal(restore.status, ENGINE.EXIT_OK, `new-root restore from needs-manual must succeed: ${combinedOutput(restore)}`);
    assert.equal(fs.readFileSync(stateFile).equals(ledgerBefore), true, "current needs-manual ledger bytes are unchanged");
    assert.equal(fileSha256(scene.dbPath), dbBefore, "current database untouched");
    assert.equal(fileSha256(scene.configPath), configBefore, "current config untouched");
    assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), programBefore, "current program untouched");
    assert.ok(fs.existsSync(path.join(newPrefix, "lib", "nexcab", "bin", "nexcab")), "isolated new program installed");
    assert.ok(fs.existsSync(path.join(newHome, "data", "nexcab.sqlite")), "isolated new database present");
  });
});

test("new-root restore rejects targets overlapping an external source backup without touching it", async () => {
  await withScene("restore-overlap-external-backup", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const backupDir = path.join(scene.work, "external-backup");
    const upgrade = runUpgrade(bExtract, bArchive, scene, ["--backup-dir", backupDir]);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade with external backup failed: ${combinedOutput(upgrade)}`);
    assert.ok(fs.existsSync(path.join(backupDir, "metadata.json")), "precondition: external backup exists");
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
    const backupBefore = snapshotTree(backupDir);
    const dbBefore = fileSha256(scene.dbPath);
    const programBefore = fileSha256(path.join(scene.installDir, "manifest.json"));
    const variants = [
      ["prefix inside backup", { restorePrefix: path.join(backupDir, "nested-prefix"), restoreHome: path.join(scene.homeRoot, "restore-home-a") }],
      ["home inside backup", { restorePrefix: path.join(scene.homeRoot, "restore-prefix-b"), restoreHome: path.join(backupDir, "nested-home") }],
      ["target equals backup", { restorePrefix: backupDir, restoreHome: path.join(scene.homeRoot, "restore-home-c") }],
    ];
    for (const [label, targets] of variants) {
      const result = runUpgradeTool(
        bExtract,
        [
          "--restore", backupDir,
          "--prefix", scene.prefix,
          "--home", scene.home,
          "--restore-prefix", targets.restorePrefix,
          "--restore-home", targets.restoreHome,
          "--json",
        ],
        scene,
      );
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `${label}: expected exit 2, got ${result.status}: ${combinedOutput(result)}`);
      assert.match(combinedOutput(result), /source backup|overlap/i, `${label}: refusal names the source backup overlap`);
      assert.deepEqual(snapshotTree(backupDir), backupBefore, `${label}: source backup tree/modes/digests unchanged`);
      assert.ok(!fs.existsSync(targets.restorePrefix) || path.resolve(targets.restorePrefix) === path.resolve(backupDir), `${label}: no target created inside backup`);
      assert.ok(!fs.existsSync(targets.restoreHome) || path.resolve(targets.restoreHome) === path.resolve(backupDir), `${label}: no target home created inside backup`);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `${label}: current database untouched`);
      assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), programBefore, `${label}: current program untouched`);
    }
  });
});

test("new-root restore rejects a source backup overlapping the upgrade state/lock directory before writing anything", async () => {
  await withScene("restore-overlap-state-lock", WORKSPACE_VERSION, async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), WORKSPACE_VERSION);
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `precondition upgrade failed: ${combinedOutput(upgrade)}`);
    const stateDir = path.join(scene.prefix, "lib", "nexcab-upgrade-state");
    const libDir = path.join(scene.prefix, "lib");
    const snapshotTree = (root) => {
      const entries = [];
      const walk = (relative) => {
        const full = relative ? path.join(root, relative) : root;
        for (const dirent of fs.readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          const child = relative ? `${relative}/${dirent.name}` : dirent.name;
          const childFull = path.join(root, child);
          if (dirent.isDirectory()) {
            entries.push(`dir:${child}`);
            walk(child);
          } else if (dirent.isFile()) {
            const stats = fs.statSync(childFull);
            entries.push(`file:${child}:${(stats.mode & 0o7777).toString(8)}:${fileSha256(childFull)}`);
          }
        }
      };
      walk("");
      return entries;
    };
    const variants = [
      ["backup equals state directory", stateDir, stateDir],
      ["backup contains state directory", libDir, libDir],
      ["state directory contains backup", path.join(stateDir, "nested-backup"), stateDir],
    ];
    const dbBefore = fileSha256(scene.dbPath);
    const programBefore = fileSha256(path.join(scene.installDir, "manifest.json"));
    for (const [label, backupPath, watchRoot] of variants) {
      const watchBefore = snapshotTree(watchRoot);
      const targetPrefix = path.join(scene.homeRoot, `restore-prefix-${label.replace(/[^a-z]/gi, "")}`);
      const targetHome = path.join(scene.homeRoot, `restore-home-${label.replace(/[^a-z]/gi, "")}`);
      const result = runUpgradeTool(
        bExtract,
        [
          "--restore", backupPath,
          "--prefix", scene.prefix,
          "--home", scene.home,
          "--restore-prefix", targetPrefix,
          "--restore-home", targetHome,
          "--json",
        ],
        scene,
      );
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `${label}: expected exit 2, got ${result.status}: ${combinedOutput(result)}`);
      assert.match(combinedOutput(result), /upgrade state directory|upgrade lock file|source backup/i, `${label}: refusal names state/lock overlap`);
      assert.deepEqual(snapshotTree(watchRoot), watchBefore, `${label}: watched tree/file set/modes/digests unchanged`);
      assert.ok(!fs.existsSync(targetPrefix) && !fs.existsSync(targetHome), `${label}: no restore target created`);
      assert.equal(fileSha256(scene.dbPath), dbBefore, `${label}: current database untouched`);
      assert.equal(fileSha256(path.join(scene.installDir, "manifest.json")), programBefore, `${label}: current program untouched`);
    }
  });
});
