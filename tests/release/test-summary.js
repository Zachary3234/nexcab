"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { ROOT, PLATFORMS, cargoVersion, digest } = require("../../scripts/release/rehearse.js");
const { encoded, writeArchive } = require("./fixtures.js");

const COMMIT = "a".repeat(40);
const TREE = "b".repeat(40);
const INPUTS = "c".repeat(64);
const VERSION = cargoVersion();
const SCRIPT = "scripts/release/summary.js";
const INSPECTION = path.join(__dirname, "fixtures", "summary-inspection.cjs");
const TARGETS = { linux: "x86_64-unknown-linux-musl", windows: "x86_64-pc-windows-msvc" };

function binaryFixture(platform, kind = "valid") {
  return Buffer.from(`nexcab-summary-fixture:${platform}:${kind}`);
}

class SummaryFixture {
  constructor(t, channel = "dev") {
    this.root = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab summary "));
    t.after(() => fs.rmSync(this.root, { recursive: true, force: true }));
    this.channel = channel;
    this.version = VERSION;
    this.repo = ROOT;
    if (channel === "candidate") this.makeCandidateSource();
  }

  makeCandidateSource() {
    this.repo = path.join(this.root, "candidate-source");
    this.version = `${VERSION}-rc.1`;
    fs.mkdirSync(this.repo);
    // The copied checker and its child process need the same locked install as the source tree.
    fs.symlinkSync(path.join(ROOT, "node_modules"), path.join(this.repo, "node_modules"), "junction");
    fs.cpSync(path.join(ROOT, "scripts"), path.join(this.repo, "scripts"), { recursive: true });
    fs.copyFileSync(path.join(ROOT, "LICENSE"), path.join(this.repo, "LICENSE"));
    const cargo = fs.readFileSync(path.join(ROOT, "Cargo.toml"), "utf8");
    fs.writeFileSync(path.join(this.repo, "Cargo.toml"), cargo.replace(
      `[workspace.package]\nversion = "${VERSION}"`, `[workspace.package]\nversion = "${this.version}"`,
    ));
    const lock = fs.readFileSync(path.join(ROOT, "Cargo.lock"), "utf8");
    fs.writeFileSync(path.join(this.repo, "Cargo.lock"), lock.replace(
      /(^name = "nexcab-[^"]+"\nversion = ")[^"]+(")/gm, (_match, before, after) => `${before}${this.version}${after}`,
    ));
  }

  input(name) {
    return path.join(this.root, name);
  }

  archive(platform, directory = platform) {
    return path.join(this.input(directory), `nexcab-${this.version}-${platform}-x86_64.${PLATFORMS[platform]}`);
  }

  writeSidecar(archive) {
    fs.writeFileSync(`${archive}.sha256`, `${digest(fs.readFileSync(archive))}  ${path.basename(archive)}\n`);
  }

  async package(platform, { directory = platform, dirty = false, cross = false, alter = () => {} } = {}) {
    const { packageInventory, expectedDependencies, readRootLock, ROOT: sourceRoot } =
      require(path.join(this.repo, "scripts/release/rehearse.js"));
    const { modes, sources } = packageInventory(platform);
    const files = Object.fromEntries(Object.keys(modes).map((name) => [
      name, sources[name] ? fs.readFileSync(path.join(sourceRoot, sources[name])) : Buffer.from("summary fixture"),
    ]));
    files.LICENSE = fs.readFileSync(path.join(sourceRoot, "LICENSE"));
    const imports = { directImports: ["KERNEL32.dll"], delayedImports: [] };
    files["DEPENDENCIES.md"] = expectedDependencies(platform, cross ? {
      target: TARGETS.windows, cross, inspections: { "nexcab.exe": imports, "nexcabd.exe": imports },
    } : undefined);
    const suffix = platform === "windows" ? ".exe" : "";
    for (const name of ["nexcab", "nexcabd"]) {
      files[`bin/${name}${suffix}`] = binaryFixture(platform);
    }
    const rust = platform === "linux" ? "1.100.1" : "1.100.0";
    const target = TARGETS[platform];
    const display = this.channel === "dev"
      ? `${this.version}+dev.${COMMIT.slice(0, 12)}${dirty ? ".dirty" : ""}` : this.version;
    const manifest = {
      product: "nexcab", platform, arch: "x86_64", channel: this.channel, version: this.version,
      license: { file: "LICENSE", spdx: "MIT" },
      source: {
        lock_sha256: digest(readRootLock()), inputs_sha256: INPUTS,
        git: { head: COMMIT, tree: TREE, dirty },
        toolchain: { rustc: `rustc ${rust} (012345678 2026-12-30)`, cargo: `cargo ${rust} (012345678 2026-12-30)` },
        build: { binary_source: "build", target, cross,
          args: `cargo ${cross ? "xwin " : ""}build --locked --bins --target ${target} --release --offline --message-format=json-render-diagnostics`,
        },
        binaries: { nexcab: cross ? null : `nexcab ${display}`, nexcabd: cross ? null : `nexcabd ${display}` },
      },
    };
    alter(manifest, files);
    manifest.files = Object.entries(files).map(([name, data]) => ({
      path: name, mode: modes[name], size: data.length, sha256: digest(data),
    }));
    files["manifest.json"] = encoded(manifest);
    files.SHA256SUMS = Buffer.from(Object.entries(files).map(([name, data]) => `${digest(data)}  ${name}\n`)
      .sort().join(""));
    const archive = this.archive(platform, directory);
    fs.mkdirSync(path.dirname(archive), { recursive: true });
    await writeArchive(archive, platform, Object.entries(files).map(([name, data]) => ({
      name, data, mode: Number.parseInt(modes[name] ?? "0644", 8),
    })));
    this.writeSidecar(archive);
  }

  run({ out = "output", rebuild = false, extra = [], inspect = true, env = process.env } = {}) {
    return spawnSync(process.execPath, [
      ...(inspect ? ["--require", INSPECTION] : []),
      path.join(this.repo, SCRIPT), "--channel", this.channel, "--version", this.version, "--tree", TREE,
      "--commit", COMMIT, "--windows", this.input("windows"), "--linux", this.input("linux"),
      ...(rebuild ? ["--linux-rebuild", this.input("linux-b"), "--windows-rebuild", this.input("windows-b")] : []),
      "--out", this.input(out), ...extra,
    ], { cwd: this.root, encoding: "utf8", timeout: 15_000, env });
  }

  reject(pattern, options, status = 1) {
    const result = this.run(options);
    assert.equal(result.status, status, result.stderr);
    assert.match(result.stderr, pattern);
    assert.equal(fs.existsSync(this.input(options?.out ?? "output")), false);
  }

  summary(out = "output") {
    return JSON.parse(fs.readFileSync(path.join(this.input(out), "summary.json"), "utf8"));
  }
}

test("developer summary preserves original bytes and records native and cross-build evidence", async (t) => {
  const fixture = new SummaryFixture(t);
  await fixture.package("linux", { dirty: true });
  await fixture.package("windows", { dirty: true, cross: true });
  for (const out of ["output", "second summary"]) {
    const result = fixture.run({ out });
    assert.equal(result.status, 0, result.stderr);
  }
  const summary = fixture.summary();
  assert.deepEqual(summary, fixture.summary("second summary"));
  assert.equal(summary.channel, "dev");
  assert.equal(summary.version, VERSION);
  assert.equal(summary.source_commit, COMMIT);
  assert.equal(summary.source_tree, TREE);
  assert.equal(summary.dirty, true);
  assert.equal(summary.inputs_sha256, INPUTS);
  assert.equal(summary.lock_sha256, digest(fs.readFileSync(path.join(ROOT, "Cargo.lock"))));
  assert.equal(summary.release_authorized, false);
  const [linux, windows] = summary.packages;
  assert.deepEqual([linux.platform, windows.platform], ["linux", "windows"]);
  assert.equal(linux.cross, false);
  assert.equal(linux.version_read_back, true);
  assert.equal(linux.native_versions.nexcab, `nexcab ${VERSION}+dev.${COMMIT.slice(0, 12)}.dirty`);
  assert.equal(windows.cross, true);
  assert.equal(windows.version_read_back, false);
  assert.deepEqual(windows.native_versions, { nexcab: null, nexcabd: null });
  const names = ["SHA256SUMS", "summary.json"];
  const lines = [];
  for (const record of summary.packages) {
    assert.equal(record.target, TARGETS[record.platform]);
    assert.equal(record.rebuild, null);
    lines.push(`${record.sha256}  ${record.path}\n`);
    for (const file of [record, record.sidecar]) {
      names.push(file.path);
      const original = fs.readFileSync(path.join(fixture.input(record.platform), file.path));
      assert.equal(file.bytes, original.length);
      assert.equal(file.sha256, digest(original));
      assert.deepEqual(fs.readFileSync(path.join(fixture.input("output"), file.path)), original);
    }
  }
  assert.deepEqual(fs.readdirSync(fixture.input("output")).sort(), names.sort());
  assert.equal(fs.readFileSync(path.join(fixture.input("output"), "SHA256SUMS"), "utf8"), lines.join(""));
  const result = fixture.run();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /already exists/);
  assert.deepEqual(fixture.summary(), summary);
});

test("candidate requires a clean native build with both exact version lines", async (t) => {
  const fixture = new SummaryFixture(t, "candidate");
  await fixture.package("linux");
  await fixture.package("windows");
  const result = fixture.run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fixture.summary().packages[1].native_versions.nexcabd, `nexcabd ${fixture.version}`);
  const cases = [
    [{ dirty: true }, /source Git mismatch/],
    [{ cross: true }, /invalid build source or target/],
    [{ alter(manifest) { manifest.source.binaries.nexcabd = null; } }, /version readback/],
  ];
  for (const [options, reason] of cases) {
    await fixture.package("windows", options);
    fixture.reject(reason, { out: "rejected" });
  }
  fixture.version = `${VERSION}-rc.0`;
  fixture.reject(/version does not match channel/, { out: "rejected" }, 2);
});

test("development summaries bind xwin notices to the inspected import tables", async (t) => {
  const fixture = new SummaryFixture(t);
  const { expectedDependencies } = require("../../scripts/release/rehearse.js");
  await fixture.package("linux");
  for (const replace of [
    () => expectedDependencies("windows"),
    (text) => Buffer.from(text.replace("nexcab.exe 普通导入：kernel32.dll", "nexcab.exe 普通导入：other.dll")),
    (text) => Buffer.from(text.replace("nexcabd.exe 普通导入：kernel32.dll\n  延迟导入：无",
      "nexcabd.exe 普通导入：kernel32.dll\n  延迟导入：other.dll")),
  ]) {
    await fixture.package("windows", { cross: true, alter(_manifest, files) {
      const original = files["DEPENDENCIES.md"];
      files["DEPENDENCIES.md"] = replace(original.toString("utf8"));
      assert.notDeepEqual(files["DEPENDENCIES.md"], original);
    } });
    fixture.reject(/third-party notices differ/);
  }
});

test("release requires two distinct byte-identical builds of both platforms", async (t) => {
  const fixture = new SummaryFixture(t, "release");
  fixture.reject(/both rebuild directories/, undefined, 2);
  for (const platform of Object.keys(PLATFORMS)) {
    await fixture.package(platform);
    await fixture.package(platform, { directory: `${platform}-b` });
  }
  const result = fixture.run({ rebuild: true });
  assert.equal(result.status, 0, result.stderr);
  for (const record of fixture.summary().packages) {
    assert.deepEqual(record.rebuild, { bytes: record.bytes, sha256: record.sha256, identical: true });
  }
  await fixture.package("windows", { directory: "windows-b", alter(manifest, files) {
    files["README.md"] = Buffer.from("different valid rebuild");
  } });
  fixture.reject(/windows rebuild bytes differ/, { rebuild: true, out: "mismatch" });
  const original = fixture.archive("windows");
  const rebuild = fixture.archive("windows", "windows-b");
  fs.unlinkSync(rebuild);
  fs.linkSync(original, rebuild);
  fixture.writeSidecar(rebuild);
  fixture.reject(/reused input file/, { rebuild: true, out: "aliased" });
});

test("workflow summary binds both native comparisons and preserves the four original files", async (t) => {
  const fixture = new SummaryFixture(t, "release");
  await fixture.package("linux");
  await fixture.package("windows");
  const originals = Object.fromEntries(["linux", "windows"].map((platform) =>
    [platform, fs.readFileSync(fixture.archive(platform))]));
  const proof = (linux = originals.linux, windows = originals.windows, run = "12345:1") => [
    "--linux-rebuild-proof", digest(linux) + ":" + linux.length,
    "--windows-rebuild-proof", digest(windows) + ":" + windows.length,
    "--rebuild-run", run, "--inputs-sha256", INPUTS,
  ];
  const result = fixture.run({ extra: proof() });
  assert.equal(result.status, 0, result.stderr);
  const summary = fixture.summary();
  for (const record of summary.packages) {
    const archive = originals[record.platform];
    assert.deepEqual(record.rebuild, {
      bytes: archive.length, sha256: digest(archive), identical: true, workflow_run_id: "12345", workflow_run_attempt: "1",
    });
    assert.deepEqual(fs.readFileSync(path.join(fixture.input("output"), record.path)), archive);
    assert.deepEqual(
      fs.readFileSync(path.join(fixture.input("output"), record.sidecar.path)),
      fs.readFileSync(fixture.archive(record.platform) + ".sha256"),
    );
  }
  assert.equal(fs.readdirSync(fixture.input("output")).length, 6);

  fixture.reject(/both workflow rebuild proofs and their run/, { out: "missing-proof", extra: proof().slice(2) }, 2);
  fixture.reject(/both workflow rebuild proofs and their run/, { out: "missing-run", extra: proof().slice(0, 4) }, 2);
  fixture.reject(/missing or invalid frozen input digest/, { out: "missing-inputs", extra: proof().slice(0, 6) }, 2);
  fixture.reject(/linux frozen checkout input digest mismatch/, {
    out: "wrong-inputs", extra: [...proof().slice(0, 7), "d".repeat(64)],
  });
  fixture.reject(/invalid rebuild workflow run/, { out: "invalid-run", extra: proof(undefined, undefined, "12345:01") }, 2);
  fixture.reject(/require a release with no local rebuild directories/, { out: "mixed", rebuild: true, extra: proof() }, 2);
  fixture.reject(/linux workflow rebuild proof does not match original bytes/, {
    out: "mismatch", extra: proof(Buffer.alloc(originals.linux.length)),
  });
  const wrongSize = proof();
  wrongSize[3] = digest(originals.windows) + ":" + (originals.windows.length + 1);
  fixture.reject(/windows workflow rebuild proof does not match original bytes/, { out: "wrong-size", extra: wrongSize });
  wrongSize[3] = digest(originals.windows) + ":9007199254740992";
  fixture.reject(/windows invalid workflow rebuild proof/, { out: "unsafe-size", extra: wrongSize }, 2);
  const dev = new SummaryFixture(t);
  dev.reject(/workflow rebuild proofs require a release/, { extra: proof() }, 2);
});

test("rejects inconsistent source and build evidence", async (t) => {
  const fixture = new SummaryFixture(t);
  await fixture.package("linux");
  const cases = [
    [(manifest) => { manifest.channel = "release"; }, /channel or version mismatch/],
    [(manifest) => { manifest.version = "9.0.0"; }, /channel or version mismatch/],
    [(manifest) => { manifest.source.git.tree = "d".repeat(40); }, /Git mismatch/],
    [(manifest) => { manifest.source.git.head = TREE; }, /Git mismatch/],
    [(manifest) => { manifest.source.lock_sha256 = INPUTS; }, /Cargo.lock mismatch/],
    [(manifest) => { manifest.source.inputs_sha256 = "d".repeat(64); }, /mixed package sources/],
    [(manifest) => { delete manifest.source.inputs_sha256; }, /invalid source input digest/],
    [(manifest) => { manifest.source.git.dirty = true; manifest.source.binaries = {
      nexcab: `nexcab ${VERSION}+dev.${COMMIT.slice(0, 12)}.dirty`,
      nexcabd: `nexcabd ${VERSION}+dev.${COMMIT.slice(0, 12)}.dirty`,
    }; }, /mixed package sources/],
    [(manifest) => { manifest.source.toolchain.rustc = "rustc 1.100.1"; }, /unexpected rustc version/],
    [(manifest) => { manifest.source.toolchain.cargo = "cargo 1.100.0-nightly"; }, /unexpected cargo version/],
    [(manifest) => { manifest.source.build.target = TARGETS.linux; }, /invalid build source or target/],
    [(manifest) => { manifest.source.build.binary_source = "bin-dir"; }, /invalid build source or target/],
    [(manifest) => { manifest.source.build.target = "x86_64-pc-windows-gnu"; }, /invalid build source or target/],
    [(manifest) => { manifest.source.build.crt = "dynamic"; }, /invalid build source or target/],
    [(manifest) => { manifest.source.build.args += " --debug"; }, /invalid build arguments/],
    [(manifest) => { manifest.source.binaries.nexcabd += "\n"; }, /version readback/],
  ];
  for (const [alter, reason] of cases) {
    await fixture.package("windows", { alter });
    fixture.reject(reason);
  }
});

test("inspects both binaries and rejects dynamic dependencies and invalid executables", async (t) => {
  const fixture = new SummaryFixture(t, "release");
  for (const platform of Object.keys(PLATFORMS)) {
    await fixture.package(platform);
    await fixture.package(platform, { directory: `${platform}-b` });
  }
  const cases = [
    ["linux", "nexcab", "wrong-arch", /expected an x86_64 ELF executable/],
    ["linux", "nexcabd", "dynamic", /expected a static Linux PIE/],
    ["windows", "nexcabd.exe", "wrong-arch", /expected an x64 PE executable/],
    ["windows", "nexcabd.exe", "dynamic", /imports dynamic C runtime DLLs/],
    ["windows", "nexcab.exe", "damaged", /llvm-readobj inspection failed/],
  ];
  for (const [platform, name, kind, reason] of cases) {
    await fixture.package(platform, { alter(_manifest, files) {
      files[`bin/${name}`] = binaryFixture(platform, kind);
    } });
    fixture.reject(reason, { rebuild: true });
    await fixture.package(platform);
  }
  fixture.reject(/readelf inspection failed/, { rebuild: true, inspect: false, env: { ...process.env, PATH: "" } });
});

test("rejects extra, absent, malformed and damaged input files", async (t) => {
  const fixture = new SummaryFixture(t);
  await fixture.package("linux");
  await fixture.package("windows");
  fixture.reject(/duplicate option/, { extra: ["--linux", fixture.input("linux")] }, 2);
  fixture.reject(/output must be outside/, { out: "linux/bundle" });
  const archive = fixture.archive("linux");
  const sidecar = `${archive}.sha256`;
  const extra = path.join(fixture.input("linux"), path.basename(fixture.archive("windows")));
  fs.writeFileSync(extra, "extra");
  fixture.reject(/must contain exactly/);
  fs.unlinkSync(extra);
  fs.unlinkSync(sidecar);
  fixture.reject(/must contain exactly/);
  fs.symlinkSync(archive, sidecar);
  fixture.reject(/regular file/);
  fs.unlinkSync(sidecar);
  fs.writeFileSync(sidecar, `${digest(fs.readFileSync(archive))}\n`);
  fixture.reject(/sidecar mismatch/);
  fs.writeFileSync(archive, "damaged");
  fixture.writeSidecar(archive);
  fixture.reject(/package.js verification failed/);
});
