"use strict";

// cli-package domain tests for the NexCab upgrade tool. Run through scripts/test-upgrade.js.

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

// Exercise both platform branches without changing the host process or calling native services.
test("Upgrade help identifies the platform package, source installation and isolated targets", () => {
  const source = fs.readFileSync(require.resolve("../upgrade.js"), "utf8");
  for (const [platform, flag, entry, archive] of [
    ["linux", "-h", "./upgrade.sh", "B.tar.gz"],
    ["win32", "--help", "& .\\upgrade.ps1", "B.zip"],
  ]) {
    const module = {};
    const exit = new Error("exit");
    let output;
    assert.throws(() => vm.runInNewContext(source, {
      module,
      require: Object.assign(() => ({}), { main: module }),
      console: { log: (text) => { output = text; } },
      process: { platform, argv: ["node", "upgrade.js", flag], exit(code) { assert.strictEqual(code, 0); throw exit; } },
    }), (error) => error === exit);
    const lines = output.split("\n");
    for (const mode of ["--archive", "--status", "--recover", "--restore-backup"]) {
      const line = lines.find((text) => text.includes(`${entry} ${mode}`));
      assert.ok(line, `missing ${entry} ${mode}`);
      assert.match(line, /--prefix <dir>.*--home <dir>/);
      if (mode === "--archive") assert.ok(line.includes(`<${archive}> --expected-sha256`));
      if (mode === "--restore-backup") assert.match(line, /--restore-prefix <new-prefix> --restore-home <new-home>/);
    }
  }
});

test("Upgrade status lists only checked default backup names and preserves the ledger result", () => {
  const source = fs.readFileSync(require.resolve("../upgrade_ops.js"), "utf8");
  const prefix = "C:\\Apps\\Example";
  const root = "C:\\Apps\\Example.nexcab-backups";
  function status(windows, { home = null, missing = false, denied = false, blocked = false } = {}) {
    const calls = [];
    const module = {};
    const stubs = {
      "node:path": windows ? path.win32 : path.posix,
      "node:fs": {
        existsSync(dir) { calls.push(["exists", dir]); return !missing; },
        lstatSync(dir) { calls.push(["lstat", dir]); return missing ? undefined : {}; },
        readdirSync(dir) { calls.push(["list", dir]); return ["nexcab-z", "other", "nexcab-a"]; },
      },
      "./upgrade.js": { WINDOWS: windows, STEP_NAMES: [] },
      "./upgrade_common.js": {
        EXIT_OK: 0,
        resolveContext: () => ({ prefix: windows ? prefix : "/app", home }),
        loadLedger: () => ({ phase: "in-progress", backup_dir: "custom" }),
        checkWindowsAncestors(dir) {
          calls.push(["check", dir]);
          if (denied) throw new Error("unsafe path");
        },
        emit: (_, report, code) => ({ ...report, code }),
      },
      "./upgrade_service.js": { unitState: () => ({ ownership: "absent" }) },
    };
    vm.runInNewContext(source, { module, require: (name) => stubs[name] || {} });
    const { facts, ledger, code } = module.exports.runStatus({ json: true });
    assert.strictEqual(code, 0);
    assert.strictEqual(ledger.backup_dir, "custom");
    assert.strictEqual(ledger.phase, "in-progress");
    assert.deepStrictEqual([...facts.backup_dirs], missing || denied || blocked ? [] : ["nexcab-a", "nexcab-z"]);
    assert.strictEqual(Boolean(facts.read_error), denied || blocked);
    return calls;
  }
  assert.deepStrictEqual(status(false), [["exists", "/app/backups"], ["list", "/app/backups"]]);
  for (const home of [null, `${root}\\data`]) {
    assert.deepStrictEqual(status(true, { home }), [["lstat", root], ["check", root], ["list", root]]);
  }
  assert.deepStrictEqual(status(true, { missing: true }), [["lstat", root]]);
  assert.deepStrictEqual(status(true, { denied: true }), [["lstat", root], ["check", root]]);
  for (const home of [root.toUpperCase(), "C:\\Apps"]) {
    assert.ok(!status(true, { home, blocked: true }).some(([action]) => action === "list"));
  }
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

  // Use a real one-page pipe so the report exceeds its capacity even on large-page hosts.
  const probe = String.raw`
import json, os, subprocess, sys
from pathlib import Path

page = os.sysconf("SC_PAGE_SIZE")
prefix = Path.home() / "prefix"
backups = prefix / "backups"
backups.mkdir(parents=True)
names = [f"nexcab-sample-backup-{i:06d}" for i in range(page // 32)]
for name in reversed(names):
    (backups / name).mkdir()
(backups / "unrelated").mkdir()

cmd = [*sys.argv[1:], "--status", "--prefix", str(prefix), "--json"]
output = Path("status.json")
with output.open("xb") as stream:
    file = subprocess.run(cmd, stdout=stream, stderr=subprocess.PIPE, timeout=20)
assert file.returncode == 0 and not file.stderr, (file.returncode, file.stderr)
expected = output.read_bytes()
assert len(expected) > page and expected.endswith(b"\n")
report = json.loads(expected)
assert report["mode"] == "status" and report["ledger"] == "none" and report["exit_class"] == 0
assert report["facts"]["prefix"] == str(prefix) and "read_error" not in report["facts"]
assert report["facts"]["backup_dirs"] == names

pipe = subprocess.run(cmd, capture_output=True, pipesize=page, timeout=20)
assert pipe.returncode == 0 and not pipe.stderr, (pipe.returncode, pipe.stderr)
assert pipe.stdout == expected, f"status pipe received {len(pipe.stdout)} of {len(expected)} bytes"
`;
  const result = spawnSync("python3", ["-I", "-B", "-c", probe, process.execPath, require.resolve("../upgrade.js")], {
    cwd: work,
    encoding: "utf8",
    timeout: 60000,
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: config, TMPDIR: work },
  });
  assert.ifError(result.error);
  assert.strictEqual(result.signal, null);
  assert.strictEqual(result.status, 0, result.stderr);
  assert.strictEqual(result.stderr, "");
});

test("CLI missing or empty option values exit 2 through the packaged upgrade entry", () => {
  const {
    ENGINE,
    run,
    makeTempDir,
    buildLinuxPackage,
    extractArchive,
    combinedOutput,
  } = require("../upgrade-test-fixture.js");
  const work = makeTempDir("cli-missing-values");
  const archive = buildLinuxPackage(path.join(work, "dist"), "0.1.0");
  const extract = extractArchive(archive, path.join(work, "extract"));
  const upgradeSh = path.join(extract, "upgrade.sh");
  const cases = [
    ["--archive"],
    ["--expected-sha256"],
    ["--prefix"],
    ["--home"],
    ["--backup-dir"],
    ["--restore-backup"],
    ["--restore-prefix"],
    ["--restore-home"],
    ["--archive", ""],
    ["--home="],
    ["--prefix", "--status"],
    ["--restore-backup", ""],
    ["--restore-prefix", ""],
  ];
  for (const args of cases) {
    const result = run("bash", [upgradeSh, ...args], { env: { ...process.env, HOME: work } });
    assert.equal(
      result.status,
      ENGINE.EXIT_REJECTED,
      `missing/empty option value ${JSON.stringify(args)} must exit 2, got ${result.status}: ${combinedOutput(result)}`,
    );
    assert.match(combinedOutput(result), /requires a (non-empty )?value|non-empty string path/i);
  }
  for (const args of [["--status", "--recover"], ["--restore-home", work], ["--restore-backup", work, "--dry-run"]]) {
    const result = run("bash", [upgradeSh, ...args], { env: { ...process.env, HOME: work } });
    assert.equal(result.status, ENGINE.EXIT_REJECTED);
    assert.match(combinedOutput(result), /conflicting operation arguments/);
  }
});
