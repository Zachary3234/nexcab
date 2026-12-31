"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { writeTarGz, writeZip } = require("../../scripts/lib/archive.js");

const {
  ROOT, PLATFORMS, cargoVersion, digest, expectedDependencies, inspect, packageInventory, pinned, readRootLock,
  snapshot, withTemporaryDirectory,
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
    this.version = cargoVersion();
    this.release = { version: this.version, channel: "dev", source_commit: null, packages: [] };
  }

  async build() {
    for (const platform of Object.keys(PLATFORMS)) await this.package(platform);
    return this;
  }

  async package(platform, {
    licenseCase = "valid", sentinel = false, executable, extra, omit,
    changeSource, binarySource = "build", binary, daemonBinary, readme, upgrade,
    notices, omitToolchain = false, editProvenance = () => {}, encodeManifest = encoded,
  } = {}) {
    const formal = this.release.channel === "release";
    const display = formal ? this.version : `${this.version}+dev.unknown`;
    const versions = { nexcab: `nexcab ${display}`, nexcabd: `nexcabd ${display}` };
    const source = {
      lock_sha256: digest(readRootLock()),
      build: { binary_source: binarySource },
      git: formal
        ? { head: this.release.source_commit, tree: "a".repeat(40), dirty: false }
        : { head: "unknown", tree: "unknown", dirty: null },
      binaries: versions,
      toolchain: { cargo: "fixture", rustc: "fixture" },
    };
    if (formal) {
      const windows = platform === "windows";
      const target = windows ? "x86_64-pc-windows-msvc" : "x86_64-unknown-linux-musl";
      const rust = windows ? "1.100.0" : "1.100.1";
      source.inputs_sha256 = digest("fixture build inputs");
      source.toolchain = { rustc: `rustc ${rust} (fixture)`, cargo: `cargo ${rust} (fixture)` };
      Object.assign(source.build, {
        target, cross: false,
        args: `cargo build --locked --bins --target ${target} --release --message-format=json-render-diagnostics`,
      });
    }
    editProvenance(source);
    const { modes, sources } = packageInventory(platform);
    if (omitToolchain) delete source.toolchain;
    const files = Object.fromEntries(Object.keys(modes).map((name) => (
      [name, sources[name] ? fs.readFileSync(path.join(ROOT, sources[name])) : Buffer.from("fixture")]
    )));
    const suffix = platform === "windows" ? ".exe" : "";
    if (binary !== undefined) files["bin/nexcab" + suffix] = binary;
    if (daemonBinary !== undefined) files["bin/nexcabd" + suffix] = daemonBinary;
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
    files["manifest.json"] = encodeManifest({
      product: "nexcab", platform, arch: "x86_64", version: this.version,
      channel: this.release.channel, source, license, files: records, ...(upgrade && { upgrade }),
    });
    files.SHA256SUMS = Buffer.from(Object.entries(files).map(([name, data]) => `${digest(data)}  ${name}\n`)
      .sort().join(""));
    const name = `nexcab-${this.version}-${platform}-x86_64.${PLATFORMS[platform]}`;
    const archive = path.join(this.root, name);
    if (executable) modes[executable] = "0755";
    const entries = Object.entries(files).map(([name, data]) => ({
      name, data, mode: Number.parseInt(modes[name] ?? "0644", 8),
    }));
    await writeArchive(archive, platform, entries);
    const data = fs.readFileSync(archive);
    const sha256 = digest(data);
    this.release.packages = this.release.packages.filter((pkg) => pkg.platform !== platform);
    this.release.packages.push({ path: name, sha256, platform, arch: "x86_64", version: this.version, size: data.length });
  }

  async check() {
    const lock = digest(readRootLock());
    return withTemporaryDirectory("nexcab-rehearsal-test-", async (directory) => {
      for (const { path: name, platform, sha256 } of this.release.packages) {
        const archive = snapshot(directory, name, pinned(path.join(this.root, name), sha256), sha256);
        await inspect(archive, platform, this.release, sha256, lock);
      }
    });
  }
}

module.exports = { ArchiveFixture, encoded, writeArchive };
