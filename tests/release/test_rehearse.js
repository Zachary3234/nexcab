"use strict";

// Synthetic package tests. No native binaries, approvals, or Git writes.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { readZip } = require("../../scripts/lib/archive.js");

const { preflight } = require("../../scripts/release/preflight.js");
const { PLATFORMS, digest, expectedDependencies } = require("../../scripts/release/rehearse.js");
const { ArchiveFixture, writeArchive } = require("./fixtures.js");

const platforms = Object.keys(PLATFORMS);

test("snapshot never authorizes", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const result = await fixture.check();
  assert.equal(result.offline_checks, true);
  assert.equal(result.release_authorized, false);
});

test("Linux preflight checks one archive without native acceptance", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const record = fixture.release.packages[0];
  const archive = path.join(fixture.root, record.path);
  const result = await preflight(archive, record.sha256);
  assert.equal(result.linux_preflight, true);
  assert.equal(result.offline_checks, false);
  assert.equal(result.release_authorized, false);
  await assert.rejects(() => preflight(archive, "f".repeat(64)), /untrusted/);
  fixture.receipt.accepted.linux.native_versions = null;
  await assert.rejects(() => fixture.check(), /missing native/);
});

test("reject invalid rehearsal inputs", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  await assert.rejects(() => fixture.check("v0.1.1"), /simulated tag/);
  await assert.rejects(() => fixture.check("v0.1.0", "f".repeat(64)), /untrusted/);
  fixture.release.channel = "candidate";
  await assert.rejects(() => fixture.check(), /candidate/);
  fixture.release.channel = "dev";
  fixture.receipt.used_tags = ["v0.1.0"];
  await assert.rejects(() => fixture.check(), /duplicate/);
  fixture.receipt.used_tags = [];
  fixture.receipt.baseline_commit = "";
  await assert.rejects(() => fixture.check(), /baseline/);
  fixture.receipt.baseline_commit = "b".repeat(40);
  fixture.release.approvals.qa = "";
  await assert.rejects(() => fixture.check(), /approvals/);
  fixture.release.approvals.qa = "test-qa";
  fixture.release.packages.pop();
  await assert.rejects(() => fixture.check(), /platform/);
});

test("reject artifact substitution", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const record = fixture.release.packages[0];
  fs.writeFileSync(path.join(fixture.root, record.path), "older artifact");
  await assert.rejects(() => fixture.check(), /untrusted/);
  record.sha256 = "0".repeat(64);
  await assert.rejects(() => fixture.check(), /acceptance/);
});

test("bind rebuild, version and source evidence", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const evidence = fixture.receipt.accepted.linux;
  evidence.rebuild_sha256 = "0".repeat(64);
  await assert.rejects(() => fixture.check(), /rebuild/);
  evidence.rebuild_sha256 = evidence.sha256;
  evidence.native_versions.nexcab = "nexcab 0.0.1";
  await assert.rejects(() => fixture.check(), /native versions/);
  fixture.receipt.source_tree = "0".repeat(40);
  await assert.rejects(() => fixture.check(), /source tree/);
});

test("reject binary bytes changed without updating internal digests", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const record = fixture.release.packages[1];
  const archive = path.join(fixture.root, record.path);
  const entries = await readZip(fs.readFileSync(archive));
  entries.find((entry) => entry.name === "bin/nexcab.exe").data = Buffer.from("changed");
  await writeArchive(archive, "windows", entries);
  const data = fs.readFileSync(archive);
  const sha256 = digest(data);
  Object.assign(record, { size: data.length, sha256 });
  Object.assign(fixture.receipt.accepted.windows, { sha256, rebuild_sha256: sha256 });
  await assert.rejects(() => fixture.check(), /package\.js/);
});

test("reject a changed ZIP descriptor even with updated external digests", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const record = fixture.release.packages.find((pkg) => pkg.platform === "windows");
  const archive = path.join(fixture.root, record.path);
  const data = fs.readFileSync(archive);
  const central = data.readUInt32LE(data.length - 6);
  assert.deepEqual(data.subarray(central - 16, central - 12), Buffer.from("PK\x07\x08"));
  data[central - 12] ^= 1;
  fs.writeFileSync(archive, data);
  const sha256 = digest(data);
  record.sha256 = sha256;
  Object.assign(fixture.receipt.accepted.windows, { sha256, rebuild_sha256: sha256 });
  await assert.rejects(() => fixture.check(), /^Error: package\.js verification failed$/);
});

test("check both native package inventories against repacked manifests", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  for (const platform of platforms) {
    const suffix = platform === "windows" ? ".exe" : "";
    const removedWrapper = platform === "windows" ? "upgrade.ps1" : "upgrade.sh";
    for (const extra of [`bin/helper${suffix}`, removedWrapper, "upgrade/upgrade.js", "upgrade/node_modules/koffi/LICENSE.txt"]) {
      await fixture.package(platform, { extra });
      await assert.rejects(() => fixture.check(), /^Error: package inventory$/, extra);
    }
    await fixture.package(platform, { omit: `bin/nexcabd${suffix}` });
    await assert.rejects(() => fixture.check(), /^Error: package inventory$/, platform);
    await fixture.package(platform);
  }
});

test("compare the installation script to its trusted source", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  for (const [platform, file] of [["linux", "install.sh"], ["windows", "install.ps1"]]) {
    await fixture.package(platform, { changeSource: file });
    await assert.rejects(() => fixture.check(), { message: `packaged source differs: ${file}` });
    await fixture.package(platform);
  }
});

test("reject upgrade declarations in the default release packages", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const upgrade = { from_versions: ["0.0.9"], schema: { from: 1, to: 1 } };
  for (const platform of platforms) {
    await fixture.package(platform, { upgrade });
    await assert.rejects(() => fixture.check(), /^Error: unexpected product or upgrade fixture$/, platform);
    await fixture.package(platform);
  }
});

test("require toolchain evidence even with updated archive and receipt digests", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  await fixture.package("linux", { omitToolchain: true });
  await assert.rejects(() => fixture.check(), /missing build toolchain/);
});

test("refuse prebuilt artifacts", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  for (const platform of platforms) {
    await fixture.package(platform, { binarySource: "bin-dir" });
    await assert.rejects(() => fixture.check(), /^Error: lockfile or build source$/, platform);
    await fixture.package(platform);
  }
});

test("check permissions for metadata absent from manifest files", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  for (const platform of platforms) {
    for (const name of ["manifest.json", "SHA256SUMS"]) {
      await fixture.package(platform, { executable: name });
      await assert.rejects(() => fixture.check(), /metadata permissions/, `${platform}: ${name}`);
    }
    await fixture.package(platform);
  }
});

test("reject replaced notices with recomputed hashes", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  const title = "## 第三方声明与许可文本";
  for (const platform of platforms) {
    const original = expectedDependencies(platform).toString("utf8");
    assert.ok(original.includes(title), platform);
    for (const changed of ["", "<!--\n" + original, original.replace(title, ""), original.replace("Apache License", "omitted")]) {
      assert.notEqual(changed, original, platform);
      await fixture.package(platform, { notices: Buffer.from(changed) });
      await assert.rejects(() => fixture.check(), /third-party notices differ/, platform);
    }
    await fixture.package(platform);
  }
});

test("verify the MIT license and its metadata", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  for (const platform of platforms) {
    for (const licenseCase of ["missing", "changed", "metadata"]) {
      await fixture.package(platform, { licenseCase });
      await assert.rejects(() => fixture.check(), /MIT license/, `${platform}: ${licenseCase}`);
    }
    await fixture.package(platform);
  }
});

test("scan both native executables for sensitive paths and keys", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  for (const platform of platforms) {
    for (const payload of [
      "-----BEGIN PRIVATE KEY-----", "C:\\Users\\windows\\Desktop\\luigi_x64\\src\\koffi\\src.cpp",
      "/home/private/src/daemon.rs",
    ]) {
      await fixture.package(platform, { binary: Buffer.from(payload) });
      await assert.rejects(() => fixture.check(), /^Error: sensitive content$/, payload);
    }
    await fixture.package(platform);
  }
});

test("scan repacked content", async (t) => {
  const fixture = await new ArchiveFixture(t).build();
  await fixture.package("windows", { sentinel: true });
  await assert.rejects(() => fixture.check(), /sensitive/);
});
