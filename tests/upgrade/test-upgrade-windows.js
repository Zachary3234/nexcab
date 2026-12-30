"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { writeZip } = require("../../scripts/lib/archive.js");

const project = path.resolve(__dirname, "../..");
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const windowsOnly = { skip: process.platform !== "win32" && "requires native Windows binaries" };

function fixture(t, version) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "nx-zip-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const target = process.env.CARGO_TARGET_DIR || path.join(project, "target");
  const bin = path.resolve(target, process.env.NEXCAB_TEST_PROFILE === "release" ? "release" : "debug");
  const worker = path.join(bin, "nexcabd.exe");
  const archive = path.join(root, "包 [test] $.zip");
  const destination = path.join(root, "解包 [test] $");
  const dist = path.join(root, "dist");
  const packed = spawnSync(process.execPath, [
    "scripts/build/package.js", "--platform", "windows", "--arch", "x86_64",
    "--skip-build", "--bin-dir", bin, "--out", dist,
    ...(version ? ["--version", version] : []),
  ], { cwd: project, encoding: "utf8" });
  assert.equal(packed.status, 0, packed.stderr || packed.stdout);
  const original = fs.readFileSync(path.join(dist, fs.readdirSync(dist).find((name) => name.endsWith(".zip"))));
  fs.writeFileSync(archive, original);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !["PATH", "LOCALAPPDATA"].includes(key.toUpperCase())));
  env.LOCALAPPDATA = root;
  env.PATH = path.join(process.env.SystemRoot, "System32");
  const run = (program, args) => {
    const result = spawnSync(program, args, { cwd: root, env, encoding: "utf8", timeout: 120000 });
    assert.ifError(result.error);
    return result;
  };
  const extract = (digest) => run(worker, ["--extract-package", archive, digest, destination]);
  return { root, archive, destination, original, extract, run };
}

test("Windows native extraction verifies an external digest and all entries before writing", windowsOnly, async (t) => {
  const { archive, destination, original, extract } = fixture(t);
  for (const invalid of ["", "not-a-digest", "0".repeat(64)]) {
    const result = extract(invalid);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /SHA-256/i);
    assert.equal(fs.existsSync(destination), false);
  }
  const conflict = await writeZip([
    { name: "bin/nexcabd.exe", mode: 0o755, data: Buffer.from("not-a-package") },
    { name: "BIN/nexcabd.exe", mode: 0o755 },
  ]);
  fs.writeFileSync(archive, conflict);
  const refused = extract(sha256(conflict));
  assert.equal(refused.status, 2, refused.stderr);
  assert.match(refused.stderr, /duplicate|collision|conflict|collid|unexpected|unsupported/i);
  assert.equal(fs.existsSync(destination), false);
  fs.writeFileSync(archive, original);
  const digest = sha256(original).toUpperCase();
  const result = extract(digest);
  assert.equal(result.status, 0, result.stderr);
  const manifest = JSON.parse(fs.readFileSync(path.join(destination, "manifest.json")));
  for (const file of manifest.files) {
    assert.equal(sha256(fs.readFileSync(path.join(destination, file.path))), file.sha256);
  }
  const before = fs.readFileSync(path.join(destination, "bin/nexcabd.exe"));
  assert.equal(extract(digest).status, 2);
  assert.deepEqual(fs.readFileSync(path.join(destination, "bin/nexcabd.exe")), before);
});

test("Windows nexcab update uses the verified sibling and preserves literal arguments", windowsOnly, (t) => {
  const { root, original, destination, extract, run } = fixture(t);
  const result = extract(sha256(original));
  assert.equal(result.status, 0, result.stderr);
  const prefix = path.join(root, "prefix with [ ] $");
  const update = () => run(path.join(destination, "bin/nexcab.exe"), ["update", "--status", "--prefix", prefix, "--json"]);
  const status = update();
  assert.equal(status.status, 0, status.stderr || status.stdout);
  assert.equal(JSON.parse(status.stdout).facts.prefix, prefix);
  assert.equal(fs.existsSync(prefix), false);
  const worker = path.join(destination, "bin/nexcabd.exe");
  const check = (pattern) => {
    const rejected = update();
    assert.equal(rejected.status, 2, rejected.stderr);
    assert.equal(rejected.stdout, "");
    assert.match(rejected.stderr, pattern);
    assert.match(rejected.stderr, /verified, extracted target package/);
    assert.equal(fs.existsSync(prefix), false);
  };
  fs.renameSync(worker, worker + ".original");
  check(/nexcabd\.exe/i);
  fs.renameSync(worker + ".original", worker);
  const manifest = path.join(destination, "manifest.json");
  const sums = path.join(destination, "SHA256SUMS");
  const data = fs.readFileSync(manifest);
  const list = fs.readFileSync(sums, "utf8");
  const changed = JSON.parse(data);
  changed.files = changed.files.filter((file) => file.path !== "bin/nexcabd.exe");
  fs.writeFileSync(manifest, JSON.stringify(changed));
  fs.writeFileSync(sums, list.replace(sha256(data), sha256(fs.readFileSync(manifest))));
  check(/missing package entry bin\/nexcabd\.exe/i);
  fs.writeFileSync(manifest, data);
  fs.writeFileSync(sums, list);
  fs.writeFileSync(worker, "modified");
  check(/inconsistent checksum for bin\/nexcabd\.exe/i);
});

test("Windows installation and removal protect the recorded home from overlapping layouts", windowsOnly, (t) => {
  // The release-candidate label is fixture metadata, never a published artifact.
  const { root, destination, original, extract, run } = fixture(t, "0.1.0-rc.1");
  const unpacked = extract(sha256(original));
  assert.equal(unpacked.status, 0, unpacked.stderr);
  const shell = path.join(process.env.SystemRoot, "System32/WindowsPowerShell/v1.0/powershell.exe");
  // The default home would be nested in this prefix. Omitted -HomeDir must
  // resolve to the recorded path instead.
  const prefix = path.join(root, "nexcab");
  const home = prefix + "-data";
  const call = (script, ...args) => run(shell, [
    "-NoProfile", "-NonInteractive", "-File", path.join(destination, script),
    "-Prefix", prefix, ...args,
  ]);
  const install = (target) => call("install.ps1", "-HomeDir", target, "-NoService");
  const uninstall = () => call("uninstall.ps1");
  const expect = (result, status) => assert.equal(result.status, status, result.stdout + result.stderr);
  for (const unsafe of [root, prefix, path.join(prefix.toUpperCase(), "home"),
    prefix + ".old", prefix + ".nexcab-upgrade-state", path.join(prefix + ".nexcab-backups", "home")]) {
    const refused = install(unsafe);
    expect(refused, 1);
    assert.match(refused.stderr, /must not overlap/i);
    assert.ok(!fs.existsSync(prefix) && !fs.existsSync(prefix + ".nexcab-upgrade-state"));
  }
  expect(install(home), 0);
  fs.mkdirSync(home);
  const retained = path.join(home, "retained.txt");
  fs.writeFileSync(retained, "user data");
  expect(install(home), 0);
  const record = path.join(prefix, ".nexcab-install.env");
  const originalRecord = fs.readFileSync(record, "utf8");
  assert.match(originalRecord, /^NEXCAB_VERSION=0\.1\.0-rc\.1$/m);
  const previous = path.join(prefix, "legacy-home");
  fs.mkdirSync(previous);
  const sentinel = path.join(previous, "identity");
  fs.writeFileSync(sentinel, "legacy data");
  const encoded = "NEXCAB_HOME_B64=" + Buffer.from(previous).toString("base64");
  const oldProgram = path.join(prefix, "bin/nexcabd.exe");
  const oldHash = sha256(fs.readFileSync(oldProgram));
  for (const changed of [
    originalRecord.replace(/^NEXCAB_HOME_B64=.+$/m, encoded),
    originalRecord.replace(/^NEXCAB_HOME_B64=.+$/m, ""),
    encoded + "\r\n" + originalRecord,
  ]) {
    fs.writeFileSync(record, changed);
    for (const action of [() => install(home), uninstall]) {
      expect(action(), 1);
      assert.equal(fs.readFileSync(record, "utf8"), changed);
      assert.equal(sha256(fs.readFileSync(oldProgram)), oldHash);
      assert.equal(fs.readFileSync(sentinel, "utf8"), "legacy data");
    }
  }
  fs.writeFileSync(record, originalRecord);
  fs.unlinkSync(sentinel);
  fs.rmdirSync(previous);
  for (let attempt = 0; attempt < 2; attempt++) {
    expect(uninstall(), 0);
    assert.ok(!fs.existsSync(prefix));
    assert.equal(fs.readFileSync(retained, "utf8"), "user data");
  }
});
