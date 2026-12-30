"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { writeTarGz, writeZip } = require("../../scripts/lib/archive.js");

const {
  ROOT, PLATFORMS, digest, expectedDependencies, packageInventory, rehearse, readRootLock,
} = require("../../scripts/release/rehearse.js");

function encoded(value) {
  return Buffer.from(JSON.stringify(value));
}

async function writeArchive(archive, platform, entries) {
  const data = await (platform === "linux" ? writeTarGz(entries) : writeZip(entries));
  fs.writeFileSync(archive, data);
}

class ArchiveFixture {
  constructor(t) {
    const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-release-fixture-"));
    t.after(() => fs.rmSync(temporary, { recursive: true, force: true }));
    this.root = temporary;
    this.manifest = path.join(temporary, "release.json");
    this.trust = path.join(temporary, "receipt.json");
    this.release = {
      version: "0.1.0", tag: "v0.1.0", channel: "dev", source_commit: null,
      source_tree: "a".repeat(40), packages: [],
      approvals: { review: "test-review", qa: "test-qa", owner: "test-owner" },
    };
    this.receipt = {
      source_tree: "a".repeat(40), baseline_commit: "b".repeat(40), used_tags: [], accepted: {},
      version_check: { mode: "pr", ok: true, checks: [
        { object: "workspace-version", actual: "0.1.0", ok: true },
        { object: "sample-and-contract-drift", baseline: "baseline " + "b".repeat(40), ok: true },
        ...["change-declaration", "member-version-inheritance", "nexcab-version", "nexcabd-version"]
          .map((object) => ({ object, ok: true })),
      ] },
    };
  }

  async build() {
    for (const platform of Object.keys(PLATFORMS)) await this.package(platform);
    return this;
  }

  async package(platform, {
    licenseCase = "valid", sentinel = false, executable, extra, omit,
    changeSource, binarySource = "build", binary, readme, upgrade,
    notices, omitToolchain = false,
  } = {}) {
    const formal = this.release.channel === "release";
    const display = formal ? "0.1.0" : "0.1.0+dev.unknown";
    const versions = { nexcab: `nexcab ${display}`, nexcabd: `nexcabd ${display}` };
    const source = {
      lock_sha256: digest(readRootLock()),
      build: { binary_source: binarySource },
      git: formal
        ? { head: this.release.source_commit, tree: this.release.source_tree, dirty: false }
        : { head: "unknown", tree: "unknown", dirty: null },
      binaries: versions,
      toolchain: { cargo: "fixture", rustc: "fixture" },
    };
    const { modes, sources } = packageInventory(platform);
    if (omitToolchain) delete source.toolchain;
    const files = Object.fromEntries(Object.keys(modes).map((name) => (
      [name, sources[name] ? fs.readFileSync(path.join(ROOT, sources[name])) : Buffer.from("fixture")]
    )));
    if (binary !== undefined) files["bin/nexcab" + (platform === "windows" ? ".exe" : "")] = binary;
    files["DEPENDENCIES.md"] = notices ?? expectedDependencies(platform);
    if (readme !== undefined) files["README.md"] = readme;
    if (extra) {
      files[extra] = Buffer.from("extra fixture");
      modes[extra] = "0644";
    }
    if (omit) delete files[omit];
    if (changeSource) files[changeSource] = Buffer.concat([files[changeSource], Buffer.from(" ")]);
    if (licenseCase === "missing") {
      delete files.LICENSE;
    } else {
      files.LICENSE = fs.readFileSync(path.join(ROOT, "LICENSE"));
      if (licenseCase === "changed") files.LICENSE = Buffer.concat([files.LICENSE, Buffer.from("Changed text")]);
    }
    const license = { file: "LICENSE", spdx: licenseCase === "metadata" ? "Apache-2.0" : "MIT" };
    if (sentinel) files["README.md"] = Buffer.from("NEXCAB_SENSITIVE_SENTINEL");
    const records = Object.entries(files).map(([name, data]) => ({
      path: name, mode: modes[name], size: data.length, sha256: digest(data),
    }));
    files["manifest.json"] = encoded({
      product: "nexcab", platform, arch: "x86_64", version: "0.1.0",
      channel: this.release.channel, source, license, files: records, ...(upgrade && { upgrade }),
    });
    files.SHA256SUMS = Buffer.from(Object.entries(files).map(([name, data]) => `${digest(data)}  ${name}\n`)
      .sort().join(""));
    const name = `nexcab-0.1.0-${platform}-x86_64.${PLATFORMS[platform]}`;
    const archive = path.join(this.root, name);
    if (executable) modes[executable] = "0755";
    const entries = Object.entries(files).map(([name, data]) => ({
      name, data, mode: Number.parseInt(modes[name] ?? "0644", 8),
    }));
    await writeArchive(archive, platform, entries);
    const data = fs.readFileSync(archive);
    const sha256 = digest(data);
    this.receipt.accepted[platform] = { sha256, rebuild_sha256: sha256, native_versions: versions };
    this.release.packages = this.release.packages.filter((pkg) => pkg.platform !== platform);
    this.release.packages.push({ path: name, sha256, platform, arch: "x86_64", version: "0.1.0", size: data.length });
  }

  check(tag = "v0.1.0", pin) {
    const manifest = encoded(this.release);
    fs.writeFileSync(this.manifest, manifest);
    this.receipt.manifest_sha256 = digest(manifest);
    const receipt = encoded(this.receipt);
    fs.writeFileSync(this.trust, receipt);
    return rehearse(this.manifest, this.trust, pin ?? digest(receipt), tag);
  }
}

module.exports = { ArchiveFixture, encoded, writeArchive };
