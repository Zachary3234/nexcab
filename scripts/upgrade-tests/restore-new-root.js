"use strict";

// restore-new-root domain tests for the NexCab upgrade tool. Run through scripts/test-upgrade.js.

const assert = require("node:assert");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const {
  ENGINE,
  OPS,
  fileSha256,
  run,
  dbSnapshot,
  buildLinuxPackage,
  extractArchive,
  runUpgrade,
  buildSuccessorPackage,
  CRASH_SUCCESSOR_SPEC,
  readLedger,
  combinedOutput,
  runUpgradeTool,
  withScene,
  makeRestoreNewRootFixture,
  runRestoreNewRoot,
  listRestoreRuntimeDirs,
  cleanupRestoreRuntimes,
  releaseStubLockHolder,
  STUB_RESTORE_DAEMON_CLEAN,
  STUB_RESTORE_DAEMON_STUCK,
} = require("../upgrade-test-fixture.js");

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

function cleanupPreserved(f, beforeRuntimes) {
  const state = preservedState(f);
  if (state.tempHome) releaseStubLockHolder(state.tempHome);
  cleanupRestoreRuntimes(beforeRuntimes);
  for (const target of [state.tempPrefix, state.tempHome]) {
    if (target && fs.existsSync(target)) fs.rmSync(target, { recursive: true, force: true });
  }
}

test("restore-backup requires both fresh isolated-root targets and rejects in-place or overlapping requests", async () => {
  await withScene("restore-targets", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const dbBefore = fileSha256(scene.dbPath);
    const programBefore = fileSha256(path.join(scene.installDir, "manifest.json"));

    const freshPrefix = path.join(scene.homeRoot, "restore-prefix");
    const freshHome = path.join(scene.homeRoot, "restore-home");
    const variants = [
      ["no targets", ["--restore-backup", backupDir]],
      ["only prefix", ["--restore-backup", backupDir, "--restore-prefix", freshPrefix]],
      ["only home", ["--restore-backup", backupDir, "--restore-home", freshHome]],
      ["overlapping targets", ["--restore-backup", backupDir, "--restore-prefix", freshPrefix, "--restore-home", path.join(freshPrefix, "nested")]],
      ["target is current prefix", ["--restore-backup", backupDir, "--restore-prefix", scene.prefix, "--restore-home", freshHome]],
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

test("restore-backup CLI builds an isolated new root and preserves the current installation", async () => {
  await withScene("restore-newroot-cli", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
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
        "--restore-backup", backupDir,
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
    const record = fs.readFileSync(path.join(newPrefix, "lib", "nexcab", ".nexcab-install.env"), "utf8");
    assert.match(record, new RegExp(`NEXCAB_HOME='${newHome.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}'`));
    assert.ok(fs.existsSync(backupDir), "backup preserved");
    assert.ok(!fs.existsSync(path.join(newHome, "services", "unlisted-service.toml")), "unlisted extra backup file is not copied into the restored root");
    assert.ok(fs.existsSync(extraBackupService), "unlisted backup file remains untouched in the backup");
    assert.equal(fs.existsSync(systemctlLog) ? fs.readFileSync(systemctlLog, "utf8") : "", "", "no real user service control during new-root restore");
  });
});

test("restore-backup rejects tampered backup evidence and leaves the current installation untouched", async () => {
  await withScene("restore-evidence-tamper", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
    const bExtract = extractArchive(bArchive, path.join(scene.work, "extract-b"));
    const upgrade = runUpgrade(bExtract, bArchive, scene);
    assert.equal(upgrade.status, ENGINE.EXIT_OK, `upgrade failed: ${combinedOutput(upgrade)}`);
    const backupDir = readLedger(scene).backup_dir;
    const metadataPath = path.join(backupDir, "metadata.json");
    const originalMetadata = fs.readFileSync(metadataPath, "utf8");
    const ownerPath = path.join(backupDir, ".backup-owner.json");
    const originalOwner = fs.readFileSync(ownerPath, "utf8");
    const dbBefore = fileSha256(scene.dbPath);
    const restore = (label) => {
      const newPrefix = path.join(scene.homeRoot, `restore-prefix-${label}`);
      const newHome = path.join(scene.homeRoot, `restore-home-${label}`);
      const result = runUpgradeTool(
        bExtract,
        ["--restore-backup", backupDir, "--prefix", scene.prefix, "--home", scene.home, "--restore-prefix", newPrefix, "--restore-home", newHome, "--json"],
        scene,
      );
      assert.equal(result.status, ENGINE.EXIT_REJECTED, `${label}: expected exit 2, got ${result.status}: ${combinedOutput(result)}`);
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
    fs.appendFileSync(path.join(backupDir, "home", "config.toml"), "\n# tampered\n");
    restore("file-digest");
  });
});

test("restore-to-new-root confirms the verification daemon stop before reporting success", () => {
  const f = makeRestoreNewRootFixture("restore-newroot-confirmed", {
    daemonScript: STUB_RESTORE_DAEMON_CLEAN,
    cliNodeId: "fixture-restored-node",
  });
  const before = new Set(listRestoreRuntimeDirs());
  let thrown = null;
  let result = null;
  try {
    result = runRestoreNewRoot(f);
  } catch (error) {
    thrown = error;
  }
  const added = listRestoreRuntimeDirs().filter((name) => !before.has(name));
  const state = preservedState(f);
  cleanupPreserved(f, before);

  assert.ok(!thrown, `the confirmed-stop path must not throw: ${thrown}`);
  assert.equal(result, ENGINE.EXIT_OK, "the confirmed stop completes the new-root restore");
  assert.equal(fileSha256(f.currentDb), f.currentDigest, "the current database is untouched");
  const record = fs.readFileSync(path.join(f.newProgramDir, ".nexcab-install.env"), "utf8");
  assert.ok(record.includes(f.newHome), "the install record points at the new home");
  assert.equal(state.marker, null, "no manual marker on success");
  assert.equal(state.tempHome, null, "temporary build was renamed into place");
  assert.deepEqual(added, [], `the verification runtime was not cleaned on success: ${added.join(", ")}`);
});

test("restore-to-new-root with an unconfirmed stop preserves the isolated build and exits 4", () => {
  const f = makeRestoreNewRootFixture("restore-newroot-stuck-verified", {
    daemonScript: STUB_RESTORE_DAEMON_STUCK,
    cliNodeId: "fixture-restored-node",
  });
  const before = new Set(listRestoreRuntimeDirs());
  let thrown = null;
  let result = null;
  const startedAt = Date.now();
  try {
    result = runRestoreNewRoot(f);
  } catch (error) {
    thrown = error;
  }
  const added = listRestoreRuntimeDirs().filter((name) => !before.has(name));
  const runtimePreserved = added.length > 0 && added.every((name) => fs.existsSync(path.join(os.tmpdir(), name)));
  const state = preservedState(f);
  const elapsed = Date.now() - startedAt;
  cleanupPreserved(f, before);

  assert.ok(thrown instanceof ENGINE.UpgradeError, `unconfirmed stop must fail with UpgradeError, got result=${result} thrown=${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `unconfirmed stop must exit 4, got ${thrown.exitClass}: ${thrown.message}`);
  assert.match(thrown.message, /stop is not confirmed|instance lock: held/i);
  assert.match(thrown.message, /service may still be running/i);
  assert.ok(!fs.existsSync(f.newHome) && !fs.existsSync(f.options.restorePrefix), "targets are not created under an unconfirmed stop");
  assert.ok(state.marker, "manual marker recorded in the preserved isolated build");
  assert.equal(state.marker.verified, true);
  assert.equal(state.marker.stop_confirmed, false);
  assert.equal(state.marker.new_home, state.tempHome);
  assert.equal(state.marker.lock_path, path.join(state.tempHome, "data", "nexcab.lock"));
  assert.equal(added.length, 1, `exactly one verification runtime directory was created, got: ${added.join(", ")}`);
  assert.equal(state.marker.runtime_dir, path.join(os.tmpdir(), added[0]));
  assert.ok(runtimePreserved, "verification runtime preserved under an unconfirmed stop");
  assert.equal(fileSha256(f.currentDb), f.currentDigest, "the current database is untouched");
  assert.ok(elapsed < 40000, `the bounded stop wait must stay bounded, took ${elapsed}ms`);
});

test("restore-to-new-root verification failure exits 4 and preserves the isolated build for confirmed and unconfirmed stops", () => {
  for (const [label, daemonScript, stopConfirmed] of [
    ["restore-newroot-failed-confirmed", STUB_RESTORE_DAEMON_CLEAN, true],
    ["restore-newroot-failed-stuck", STUB_RESTORE_DAEMON_STUCK, false],
  ]) {
    const f = makeRestoreNewRootFixture(label, {
      daemonScript,
      cliNodeId: "fixture-other-node",
    });
    const before = new Set(listRestoreRuntimeDirs());
    let thrown = null;
    let result = null;
    try {
      result = runRestoreNewRoot(f);
    } catch (error) {
      thrown = error;
    }
    const added = listRestoreRuntimeDirs().filter((name) => !before.has(name));
    const runtimePreserved = added.length > 0 && added.every((name) => fs.existsSync(path.join(os.tmpdir(), name)));
    const state = preservedState(f);
    cleanupPreserved(f, before);
    assert.ok(thrown instanceof ENGINE.UpgradeError, `${label}: verification failure must throw, got result=${result}`);
    assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `${label}: verification failure must exit 4: ${thrown.message}`);
    assert.match(thrown.message, /did not verify/i, `${label}: refusal reason`);
    if (stopConfirmed) {
      assert.match(thrown.message, /confirmed stopped/i, `${label}: stop confirmed reporting`);
    } else {
      assert.match(thrown.message, /stop is not confirmed|service may still be running/i, `${label}: stop reporting`);
    }
    assert.ok(state.marker, `${label}: manual marker recorded`);
    assert.equal(state.marker.verified, false);
    assert.equal(state.marker.stop_confirmed, stopConfirmed);
    assert.ok(state.tempHome && state.tempPrefix, `${label}: isolated build preserved`);
    assert.equal(added.length, 1, `${label}: verification runtime created`);
    assert.ok(runtimePreserved, `${label}: verification runtime preserved on failure`);
    assert.equal(fileSha256(f.currentDb), f.currentDigest, `${label}: current database untouched`);
  }
});

test("restore-to-new-root refuses a concurrently appearing prefix target and preserves the pending home", () => {
  const f = makeRestoreNewRootFixture("restore-newroot-race-prefix", {
    daemonScript: STUB_RESTORE_DAEMON_CLEAN,
    cliNodeId: "fixture-restored-node",
  });
  const before = new Set(listRestoreRuntimeDirs());
  const realPython = run("sh", ["-c", "command -v python3"]).stdout.trim();
  const stubDir = path.join(f.base, "python-stub");
  fs.mkdirSync(stubDir, { recursive: true });
  const countFile = path.join(f.base, "rename-count");
  fs.writeFileSync(
    path.join(stubDir, "python3"),
    `#!/bin/sh\nif printf '%s\\n' "$*" | grep -q renameat2; then\n  n=$(cat ${JSON.stringify(countFile)} 2>/dev/null || echo 0)\n  n=$((n + 1))\n  printf '%s' "$n" > ${JSON.stringify(countFile)}\n  "$REAL_PYTHON3" "$@"\n  rc=$?\n  if [ "$n" -eq 1 ] && [ "$rc" -eq 0 ]; then\n    mkdir -p "$WRAP_TARGET_PREFIX"\n  fi\n  exit "$rc"\nfi\nexec "$REAL_PYTHON3" "$@"\n`,
    { mode: 0o755 },
  );
  const realPath = process.env.PATH;
  let thrown = null;
  try {
    process.env.PATH = `${stubDir}:${realPath}`;
    process.env.REAL_PYTHON3 = realPython;
    process.env.WRAP_TARGET_PREFIX = f.options.restorePrefix;
    runRestoreNewRoot(f);
  } catch (error) {
    thrown = error;
  } finally {
    process.env.PATH = realPath;
    delete process.env.REAL_PYTHON3;
    delete process.env.WRAP_TARGET_PREFIX;
  }
  const state = preservedState(f);
  const runtimeAdded = listRestoreRuntimeDirs().filter((name) => !before.has(name));
  const concurrentTargetExists = fs.existsSync(f.options.restorePrefix);
  const publishedHomeExists = fs.existsSync(f.newHome);
  const prefixPending = Boolean(state.tempPrefix && fs.existsSync(path.join(state.tempPrefix, ".nexcab-restore-pending")));
  const homePending = fs.existsSync(path.join(f.newHome, ".nexcab-restore-pending"));
  cleanupPreserved(f, before);
  if (fs.existsSync(f.options.restorePrefix)) fs.rmSync(f.options.restorePrefix, { recursive: true, force: true });

  assert.ok(thrown instanceof ENGINE.UpgradeError, `concurrent target must fail with UpgradeError: ${thrown}`);
  assert.equal(thrown.exitClass, ENGINE.EXIT_MANUAL, `concurrent target must exit 4: ${thrown.message}`);
  assert.match(thrown.message, /EEXIST|atomic|preserved/i);
  assert.ok(concurrentTargetExists, "the concurrently appearing target prefix is left untouched");
  assert.ok(publishedHomeExists, "the published home was not moved again");
  assert.ok(prefixPending, "pending marker remains in the preserved prefix build");
  assert.ok(homePending, "pending marker remains in the published home");
  assert.ok(thrown.message.includes(f.newHome) && thrown.message.includes(state.tempPrefix), "both preserved paths are reported");
  assert.equal(fileSha256(f.currentDb), f.currentDigest, "the current database is untouched");
  assert.ok(runtimeAdded.length === 1, "verification runtime is preserved on failed publication");
});

test("restore-to-new-root kill between the two atomic renames leaves identifiable pending markers", () => {
  const f = makeRestoreNewRootFixture("restore-newroot-kill-publish", {
    daemonScript: STUB_RESTORE_DAEMON_CLEAN,
    cliNodeId: "fixture-restored-node",
  });
  const before = new Set(listRestoreRuntimeDirs());
  const realPython = run("sh", ["-c", "command -v python3"]).stdout.trim();
  const stubDir = path.join(f.base, "python-kill-stub");
  fs.mkdirSync(stubDir, { recursive: true });
  const countFile = path.join(f.base, "kill-rename-count");
  fs.writeFileSync(
    path.join(stubDir, "python3"),
    `#!/bin/sh\nif printf '%s\\n' "$*" | grep -q renameat2; then\n  n=$(cat ${JSON.stringify(countFile)} 2>/dev/null || echo 0)\n  n=$((n + 1))\n  printf '%s' "$n" > ${JSON.stringify(countFile)}\n  "$REAL_PYTHON3" "$@"\n  rc=$?\n  if [ "$n" -eq 1 ] && [ "$rc" -eq 0 ]; then\n    kill -KILL "$PPID"\n  fi\n  exit "$rc"\nfi\nexec "$REAL_PYTHON3" "$@"\n`,
    { mode: 0o755 },
  );
  const metadataPath = path.join(f.backupDir, "metadata.json");
  const repoRoot = path.resolve(__dirname, "..", "..");
  const childCode = `
const fs = require("node:fs");
const path = require("node:path");
const [repo, backupDir, metadataPath, prefix, home, restorePrefix, restoreHome] = process.argv.slice(1);
const OPS = require(path.join(repo, "scripts", "upgrade_ops.js"));
const metadata = JSON.parse(fs.readFileSync(metadataPath, "utf8"));
OPS.__test.restoreToNewRoot(
  { prefix, home, programDir: path.join(prefix, "lib", "nexcab"), homeEnv: path.dirname(home) },
  { restorePrefix, restoreHome, json: false },
  backupDir,
  metadata,
);
`;
  const child = spawnSync(process.execPath, [
    "-e", childCode, repoRoot, f.backupDir, metadataPath, f.ctx.prefix, f.ctx.home,
    f.options.restorePrefix, f.options.restoreHome,
  ], {
    encoding: "utf8",
    timeout: 60000,
    env: {
      ...process.env,
      PATH: `${stubDir}:${process.env.PATH}`,
      REAL_PYTHON3: realPython,
    },
  });
  const runtimeAdded = listRestoreRuntimeDirs().filter((name) => !before.has(name));
  const state = preservedState(f);
  const homePublished = fs.existsSync(f.newHome);
  const homePending = homePublished && fs.existsSync(path.join(f.newHome, ".nexcab-restore-pending"));
  const prefixPublished = fs.existsSync(f.options.restorePrefix);
  const tempPrefixPending = Boolean(state.tempPrefix && fs.existsSync(path.join(state.tempPrefix, ".nexcab-restore-pending")));
  cleanupPreserved(f, before);
  if (fs.existsSync(f.newHome)) fs.rmSync(f.newHome, { recursive: true, force: true });

  assert.equal(child.signal, "SIGKILL", `restore process was not killed between the renames: status=${child.status} stderr=${child.stderr}`);
  assert.equal(child.status, null);
  assert.ok(homePublished, "home rename completed before the kill");
  assert.ok(homePending, "published home carries the incomplete-publication pending marker");
  assert.ok(!prefixPublished, "prefix target was not published");
  assert.ok(tempPrefixPending, "unpublished prefix build carries the pending marker");
  assert.equal(state.tempHome, null, "home build was moved to the target before the kill");
  assert.equal(fileSha256(f.currentDb), f.currentDigest, "the current database is untouched");
  assert.ok(runtimeAdded.length === 1, "verification runtime is preserved on the interrupted publication");
});

test("restore-backup succeeds from a needs-manual current ledger without modifying it", async () => {
  await withScene("restore-from-needs-manual", "0.1.0", async (scene) => {
    const successorArchive = buildSuccessorPackage(scene.work, "restore-needs-manual", CRASH_SUCCESSOR_SPEC);
    const successorExtract = extractArchive(successorArchive, path.join(scene.work, "extract-successor"));
    const failed = runUpgrade(successorExtract, successorArchive, scene);
    assert.equal(failed.status, ENGINE.EXIT_MANUAL, `successor failure must create needs-manual scene: ${combinedOutput(failed)}`);
    const stateFile = path.join(scene.prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
    const ledgerBefore = fs.readFileSync(stateFile);
    const ledger = JSON.parse(ledgerBefore.toString("utf8"));
    assert.equal(ledger.phase, "needs-manual");
    assert.ok(ledger.failure && /--restore-backup/.test(ledger.failure.manual_path || ""));
    const manualPath = ledger.failure.manual_path || "";
    assert.match(manualPath, /without modifying or clearing the current ledger/i);
    const commandLine = manualPath.split("\n").find((line) => line.includes("./upgrade.sh --restore-backup"));
    assert.ok(commandLine, `manual path includes the executable shell command line: ${manualPath}`);
    const shellCommand = commandLine.slice(commandLine.indexOf("./upgrade.sh"));
    const parsedCommand = spawnSync(
      "python3",
      ["-c", "import json, shlex, sys; print(json.dumps(shlex.split(sys.argv[1])))", shellCommand],
      { encoding: "utf8" },
    );
    assert.equal(parsedCommand.status, 0, `manual command is not valid POSIX shell words: ${parsedCommand.stderr}`);
    const shellArgs = JSON.parse(parsedCommand.stdout);
    const argValue = (flag) => {
      const index = shellArgs.indexOf(flag);
      assert.ok(index >= 0 && index + 1 < shellArgs.length, `manual command has ${flag}`);
      return shellArgs[index + 1];
    };
    const backupDir = ledger.backup_dir;
    assert.equal(path.resolve(argValue("--restore-backup")), path.resolve(backupDir), "manual command names the recorded backup");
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
  await withScene("restore-overlap-external-backup", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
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
          "--restore-backup", backupDir,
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
  await withScene("restore-overlap-state-lock", "0.1.0", async (scene) => {
    const bArchive = buildLinuxPackage(path.join(scene.work, "dist-b"), "0.1.0");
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
          "--restore-backup", backupPath,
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
