"use strict";

// cli-package domain tests for the NexCab upgrade tool. Run through tests/upgrade/test-upgrade.js.

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { WORKSPACE_VERSION, extractArchive, buildLinuxPackage, makeTempDir, run } = require("../fixtures/scene.cjs");

function packageCli(work) {
  const archive = buildLinuxPackage(path.join(work, "dist"), "0.1.0");
  return path.join(extractArchive(archive, path.join(work, "package")), "bin", "nexcab");
}

test("Upgrade help identifies the platform package, source installation and isolated targets", () => {
  const cli = packageCli(makeTempDir("update-help"));
  for (const flag of ["-h", "--help"]) {
    const help = run(cli, ["update", flag]);
    assert.equal(help.status, 0);
    const output = help.stdout.replace(/\s+/g, " ");
    for (const mode of ["--archive", "--status", "--recover", "--restore"]) {
      const line = output.split("nexcab update ").find((text) => text.startsWith(mode));
      assert.ok(line, "missing " + mode);
      assert.match(line, /--prefix <DIR>.*--home <DIR>/);
      if (mode === "--archive") assert.match(line, /--archive <FILE> --expected-sha256 <SHA256>/);
      if (mode === "--restore") assert.match(line, /--restore-prefix <NEW_DIR> --restore-home <NEW_DIR>/);
    }
    assert.match(output, /verified, extracted target package/);
    assert.match(output, /original package manager/);
  }
});

test("Upgrade status lists only checked default backup names and preserves the ledger result", () => {
  const home = makeTempDir("status-names");
  const cli = packageCli(home);
  const prefix = path.join(home, "prefix");
  const state = path.join(prefix, "lib/nexcab-upgrade-state");
  const backup = path.join(prefix, "backups");
  const file = path.join(state, ".upgrade-state.json");
  fs.mkdirSync(state, { recursive: true });
  const status = (expected, readError = false, data = path.join(home, "data")) => {
    const ledger = JSON.stringify({
      tool: "nexcab update", opid: "names", home: data, prefix, phase: "in-progress",
      steps: {}, artifacts: {}, source: {}, target: {}, backup_dir: "custom",
    });
    fs.writeFileSync(file, ledger, { mode: 0o600 });
    const result = run(cli, ["update", "--status", "--prefix", prefix, "--json"], { env: { ...process.env, HOME: home } });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const { facts, ledger: saved } = JSON.parse(result.stdout);
    assert.equal(saved.backup_dir, "custom");
    assert.equal(saved.phase, "in-progress");
    assert.deepEqual(facts.backup_dirs, expected);
    assert.equal(Boolean(facts.read_error), readError);
    assert.equal(fs.readFileSync(file, "utf8"), ledger);
  };
  status([]);
  const textStatus = run(cli, ["update", "--status", "--prefix", prefix], { env: { ...process.env, HOME: home } });
  assert.equal(textStatus.status, 0, textStatus.stderr);
  assert.equal(textStatus.stderr, "");
  assert.equal(textStatus.stdout, "nexcab update: operation names is in-progress. Check the steps above and use --recover.\n");
  fs.mkdirSync(backup);
  for (const label of ["nexcab-z", "other", "nexcab-a"]) fs.mkdirSync(path.join(backup, label));
  status(["nexcab-a", "nexcab-z"]);
  status([], true, backup);
  fs.renameSync(backup, backup + "-other");
  fs.symlinkSync(backup + "-other", backup);
  status([], true);
});

test("Upgrade status writes complete JSON to a Linux pipe", { skip: process.platform !== "linux" }, (t) => {
  const os = require("node:os");
  const { spawnSync } = require("node:child_process");
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "cli-status-pipe-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const home = path.join(work, "user");
  const config = path.join(work, "config");
  fs.mkdirSync(home);
  fs.mkdirSync(config);

  const probe = path.join(work, "status-pipe");
  const source = path.join(__dirname, "../fixtures/status-pipe.rs");
  const built = spawnSync("rustc", ["--edition=2024", source, "-o", probe], { cwd: work, timeout: 20000, encoding: "utf8" });
  assert.ifError(built.error);
  assert.equal(built.status, 0, built.stderr);
  const pageSize = spawnSync(probe, ["--page-size"], { timeout: 20000, encoding: "utf8" });
  assert.ifError(pageSize.error);
  assert.equal(pageSize.status, 0, pageSize.stderr);
  const page = Number(pageSize.stdout.trim());
  assert.ok(Number.isInteger(page) && page > 0, "Linux page size is available");

  const prefix = path.join(home, "prefix");
  const backups = path.join(prefix, "backups");
  fs.mkdirSync(backups, { recursive: true });
  const names = Array.from({ length: Math.floor(page / 32) }, (_, i) =>
    `nexcab-sample-backup-${String(i).padStart(6, "0")}`);
  for (const name of [...names].reverse()) fs.mkdirSync(path.join(backups, name));
  fs.mkdirSync(path.join(backups, "unrelated"));

  const cli = packageCli(work);
  const args = ["update", "--status", "--prefix", prefix, "--json"];
  const options = { cwd: work, timeout: 20000, env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: config, TMPDIR: work } };
  const outputPath = path.join(work, "status.json");
  const output = fs.openSync(outputPath, "wx");
  try {
    const result = spawnSync(cli, args, { ...options, stdio: ["ignore", output, "pipe"] });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.equal(result.status, 0, result.stderr.toString());
    assert.equal(result.stderr.toString(), "");
  } finally {
    fs.closeSync(output);
  }
  const expected = fs.readFileSync(outputPath);
  assert.ok(expected.length > page && expected.at(-1) === 0x0a, "complete report is larger than a page");
  const report = JSON.parse(expected.toString("utf8"));
  assert.equal(report.mode, "status");
  assert.equal(report.ledger, "none");
  assert.equal(report.exit_class, 0);
  assert.equal(report.facts.prefix, prefix);
  assert.ok(!Object.hasOwn(report.facts, "read_error"));
  assert.deepEqual(report.facts.backup_dirs, names);

  // Compare with a real one-page pipe, even on Linux hosts with large pages.
  const piped = spawnSync(probe, [cli, ...args], options);
  assert.ifError(piped.error);
  assert.equal(piped.signal, null);
  assert.equal(piped.status, 0, piped.stderr.toString());
  assert.equal(piped.stderr.toString(), "");
  assert.ok(piped.stdout.equals(expected), `status pipe received ${piped.stdout.length} of ${expected.length} bytes`);
});

test("Packaged upgrade reports parameter errors and the usage hint on stderr", () => {
  const { ENGINE, combinedOutput } = require("../fixtures/scene.cjs");
  const work = makeTempDir("cli-missing-values");
  const cli = packageCli(work);
  const update = (...args) => run(cli, ["update", ...args], { env: { ...process.env, HOME: work } });
  const expectUsage = (args, code, message) => {
    const result = update(...args);
    const label = JSON.stringify(args);
    assert.equal(result.status, code, `${label}: ${combinedOutput(result)}`);
    assert.equal(result.stdout, "", label);
    assert.equal(result.stderr, `nexcab update: ${message}\nRun 'nexcab update --help' for usage.\n`, label);
  };
  const cases = [
    ["--archive"],
    ["--expected-sha256"],
    ["--prefix"],
    ["--home"],
    ["--backup-dir"],
    ["--restore"],
    ["--restore-prefix"],
    ["--restore-home"],
    ["--archive", ""],
    ["--home="],
    ["--prefix", "--status"],
    ["--restore", ""],
    ["--restore-prefix", ""],
  ];
  for (const args of cases) {
    const option = args[0].split("=")[0];
    expectUsage(args, ENGINE.EXIT_REJECTED, `${option} requires a non-empty value`);
  }
  for (const args of [["--status", "--recover"], ["--restore-home", work], ["--restore", work, "--dry-run"]]) {
    expectUsage(args, ENGINE.EXIT_REJECTED, "conflicting operation arguments; --restore-prefix and --restore-home require --restore");
  }
  expectUsage(["--unknown\noption"], 1, "unknown argument: --unknown option");
  expectUsage(["--help", "extra"], 1, "unknown argument: --help");

  const missingTargets = "restore only supports an isolated new root: both --restore-prefix and --restore-home with fresh paths are required; the existing installation is not modified";
  for (const targets of [[], ["--restore-prefix", "new"], ["--restore-home", "new"]]) {
    expectUsage(["--restore", work, ...targets], ENGINE.EXIT_REJECTED, missingTargets);
  }
  expectUsage(["--restore", work, "--restore-prefix", " ", "--restore-home", "new"],
    ENGINE.EXIT_REJECTED, "--restore-prefix and --restore-home must not be blank");
  const restore = update("--restore", work, "--json");
  assert.equal(restore.status, ENGINE.EXIT_REJECTED, combinedOutput(restore));
  assert.equal(restore.stderr, "");
  assert.deepEqual(JSON.parse(restore.stdout), {
    tool: "nexcab update",
    mode: "restore",
    message: missingTargets,
    exit_class: ENGINE.EXIT_REJECTED,
  });

  const json = update("--unknown\noption", "--json");
  assert.equal(json.status, 1, combinedOutput(json));
  assert.equal(json.stderr, "");
  assert.deepEqual(JSON.parse(json.stdout), {
    tool: "nexcab update",
    message: "unknown argument: --unknown\noption",
    exit_class: 1,
  });
});

test("Linux update and restore use the installed default home even after the shell environment changes", async () => {
  const { withScene, runUpgradeTool, fileSha256, readLedger, dbSnapshot,
    startDaemon, waitForStatus, stopDaemon } = require("../fixtures/scene.cjs");
  await withScene("default-home", WORKSPACE_VERSION, async (scene) => {
    const other = path.join(scene.homeRoot, "other");
    const env = {
      HOME: scene.homeRoot, NEXCAB_HOME: other, XDG_CONFIG_HOME: path.join(scene.homeRoot, ".config"),
      XDG_RUNTIME_DIR: scene.runtimeDir,
    };
    const sourceRecord = path.join(scene.installDir, ".nexcab-install.env");
    const recorded = () => fs.readFileSync(sourceRecord, "utf8").split("\n").includes(`NEXCAB_HOME='${scene.home}'`);
    assert.ok(recorded());
    // The first run used no --home. Restart with the installed service arguments.
    const managed = startDaemon(scene.installDir, scene.home, scene.runtimeDir, { ...env, NEXCAB_HOME: scene.home });
    try {
      const status = await waitForStatus(scene.installDir, scene.runtimeDir);
      assert.equal(status.status, 0, status.stderr);
    } finally {
      await stopDaemon(managed, scene.lockPath);
    }
    assert.ok(scene.before.tables.invites.rows > 0);
    assert.deepEqual(dbSnapshot(scene.dbPath).tables.invites, scene.before.tables.invites);
    const update = (...args) => runUpgradeTool(scene.aExtract, ["--prefix", scene.prefix, "--json", ...args], scene, env);
    const success = (...args) => {
      const result = update(...args);
      assert.equal(result.status, 0, result.stderr || result.stdout);
      return JSON.parse(result.stdout);
    };
    const request = ["--archive", scene.aArchive, "--expected-sha256", fileSha256(scene.aArchive), "--no-service"];
    const mismatch = update(...request, "--dry-run", "--home", other);
    assert.equal(mismatch.status, 2);
    assert.match(JSON.parse(mismatch.stdout).message, /--home does not match/);
    assert.equal(readLedger(scene), null);
    assert.equal(success(...request, "--dry-run").path_kind, "replacement");
    assert.equal(success(...request).path_kind, "replacement");
    const ledger = readLedger(scene);
    assert.equal(ledger.home, path.join(scene.homeRoot, ".nexcab"));
    assert.equal(success("--status").facts.home, scene.home);
    assert.equal(success("--recover").opid, ledger.opid);
    const metadata = JSON.parse(fs.readFileSync(path.join(ledger.backup_dir, "metadata.json"), "utf8"));
    assert.equal(metadata.home, scene.home);
    assert.ok(recorded());

    const beforeRestore = fileSha256(scene.dbPath);
    const restored = path.join(scene.homeRoot, "restored");
    const prefix = path.join(scene.homeRoot, "new-prefix");
    success("--restore", ledger.backup_dir, "--restore-prefix", prefix, "--restore-home", restored);
    const record = path.join(prefix, "lib", "nexcab", ".nexcab-install.env");
    assert.ok(fs.readFileSync(record, "utf8").split("\n").includes(`NEXCAB_HOME='${restored}'`));
    const snapshot = dbSnapshot(path.join(restored, "data", "nexcab.sqlite"));
    assert.equal(snapshot.node_id, scene.before.nodeId);
    assert.deepEqual(snapshot.tables.invites, scene.before.tables.invites);
    assert.equal(fileSha256(path.join(restored, "config.toml")), scene.before.config);
    assert.equal(fileSha256(scene.dbPath), beforeRestore);
    assert.equal(fs.existsSync(other), false);
  }, { defaultHome: true });
});

test("nexcab update uses the extracted target package for offline upgrade and recovery", async () => {
  const { withScene, run, fileSha256, readLedger, dbSnapshot } = require("../fixtures/scene.cjs");
  await withScene("update-cli", WORKSPACE_VERSION, async (scene) => {
    const cli = path.join(scene.aExtract, "bin", "nexcab");
    const options = { cwd: scene.work, env: { ...process.env, HOME: scene.homeRoot } };
    const roots = ["--prefix", scene.prefix, "--home", scene.home];
    const update = (...args) => run(cli, ["update", ...roots, "--json", ...args], options);
    function success(result) {
      assert.equal(result.status, 0, result.stderr || result.stdout);
      const report = JSON.parse(result.stdout);
      assert.equal(report.exit_class, 0);
      assert.equal(report.tool, "nexcab update");
      return report;
    }

    const digest = fileSha256(scene.aArchive);
    const upgrade = ["--archive", path.relative(scene.work, scene.aArchive), "--expected-sha256", digest, "--no-service"];
    const original = fileSha256(scene.dbPath);
    const module = path.join(scene.aExtract, "bin", "nexcabd");
    fs.renameSync(module, module + ".original");
    const incomplete = update("--status");
    assert.notEqual(incomplete.status, 0);
    assert.match(incomplete.stderr, /verified, extracted target package/i);
    assert.equal(readLedger(scene), null);
    fs.renameSync(module + ".original", module);
    const badArgs = ["--archive", scene.aArchive, "--expected-sha256", "0".repeat(64)];
    const bad = update(...badArgs);
    assert.equal(bad.status, 2);
    const rejection = JSON.parse(bad.stdout);
    assert.equal(rejection.exit_class, 2);
    assert.match(rejection.message, /SHA-256 mismatch/);
    const textRejection = run(cli, ["update", ...roots, ...badArgs], options);
    assert.equal(textRejection.status, 2, textRejection.stderr);
    assert.equal(textRejection.stdout, "");
    assert.equal(textRejection.stderr, `nexcab update: ${rejection.message}\n`);
    const manifestPath = path.join(scene.installDir, "manifest.json");
    const originalManifest = fs.readFileSync(manifestPath);
    const prototypeManifest = JSON.parse(originalManifest);
    prototypeManifest.files.push({ path: "upgrade.sh" });
    try {
      fs.writeFileSync(manifestPath, JSON.stringify(prototypeManifest));
      const invalidSource = update(...upgrade, "--dry-run");
      assert.equal(invalidSource.status, 2, invalidSource.stderr || invalidSource.stdout);
      assert.match(JSON.parse(invalidSource.stdout).message, /unrecognized installation channel/i);
      assert.equal(fileSha256(scene.dbPath), original);
      assert.equal(readLedger(scene), null);
    } finally {
      fs.writeFileSync(manifestPath, originalManifest);
    }
    const preview = success(update(...upgrade, "--dry-run"));
    assert.equal(preview.path_kind, "replacement");
    assert.doesNotMatch(JSON.stringify(preview), /maintenance|upgrade[- ]worker/i);
    const config = fs.readFileSync(scene.configPath);
    try {
      for (const unsupported of ["broken = [\n", "# Old placeholder\n", "[node]\n", "[daemon]\n[gateway]\n"]) {
        fs.writeFileSync(scene.configPath, unsupported);
        const invalid = update(...upgrade, "--dry-run");
        assert.equal(invalid.status, 2);
        const { message } = JSON.parse(invalid.stdout);
        assert.match(message, /configuration parsing failed/i);
        assert.doesNotMatch(message, /maintenance|upgrade[- ]worker|parse-config/i);
        assert.equal(fs.readFileSync(scene.configPath, "utf8"), unsupported);
      }
    } finally {
      fs.writeFileSync(scene.configPath, config);
    }
    assert.equal(fileSha256(scene.dbPath), original);
    assert.equal(readLedger(scene), null);

    assert.equal(success(update(...upgrade)).path_kind, "replacement");
    const ledger = readLedger(scene);
    assert.equal(ledger.phase, "completed");
    assert.equal(ledger.tool, "nexcab update");
    assert.equal(success(update("--status")).ledger.phase, "completed");
    assert.equal(success(update("--recover")).opid, ledger.opid);

    const beforeRestore = fileSha256(scene.dbPath);
    const home = path.join(scene.homeRoot, "restored data");
    const prefix = path.join(scene.homeRoot, "restored programs");
    const restoreTargets = ["--restore-home", home, "--restore-prefix", prefix];
    const oldRestore = update("--restore-backup", ledger.backup_dir, ...restoreTargets);
    assert.equal(oldRestore.status, 1, oldRestore.stderr || oldRestore.stdout);
    assert.equal(JSON.parse(oldRestore.stdout).message, "unknown argument: --restore-backup");
    assert.equal(fs.existsSync(home), false);
    assert.equal(fs.existsSync(prefix), false);
    const restored = success(update("--restore", ledger.backup_dir, ...restoreTargets));
    assert.equal(restored.mode, "restore");
    assert.equal(dbSnapshot(path.join(home, "data", "nexcab.sqlite")).node_id, scene.before.nodeId);
    assert.ok(fs.existsSync(path.join(prefix, "lib", "nexcab", "bin", "nexcabd")));
    assert.equal(fileSha256(scene.dbPath), beforeRestore);
    assert.deepStrictEqual(readLedger(scene), ledger);
  });
});
