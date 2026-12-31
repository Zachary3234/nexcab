"use strict";

// Read-only first-release rehearsal. Never run programs from the archives.
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isDeepStrictEqual: equal, parseArgs } = require("node:util");
const { readTarGz, readZip } = require("../lib/archive.js");
const { parseStrictJson, parseToml } = require("../lib/metadata.js");

const ROOT = fs.realpathSync(path.join(__dirname, "../.."));
const PLATFORMS = { linux: "tar.gz", windows: "zip" };
const SENSITIVE = /NEXCAB_SENSITIVE_SENTINEL|-----BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY-----|\/home\/[^/\x09-\x0d\x20]+\/|[A-Za-z]:[\\/]Users[\\/]/i;

function requireCheck(value, reason) {
  if (!value) throw new Error(reason);
}

function digest(data) {
  return createHash("sha256").update(data).digest("hex");
}

function pinned(file, expected) {
  requireCheck(fs.lstatSync(file, { throwIfNoEntry: false })?.isFile(), "missing regular input");
  const data = fs.readFileSync(file);
  requireCheck(digest(data) === expected, "untrusted digest");
  return data;
}

async function withTemporaryDirectory(prefix, run) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await run(directory);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

function readRootText(name) {
  return fs.readFileSync(path.join(ROOT, name), "utf8");
}

function cargoVersion() {
  return parseToml(readRootText("Cargo.toml")).workspace.package.version;
}

function readRootLock() {
  return fs.readFileSync(path.join(ROOT, "Cargo.lock"));
}

function sameKeys(actual, expected) {
  return equal(new Set(actual), new Set(expected));
}

function parseCli(args, { options = {}, positionals = 0 } = {}) {
  const definitions = Object.fromEntries(Object.keys(options).map((key) => [key, { type: "string" }]));
  const parsed = parseArgs({
    args,
    options: { ...definitions, help: { type: "boolean", short: "h" } },
    allowPositionals: positionals > 0,
  });
  if (parsed.values.help) return parsed;
  requireCheck(parsed.positionals.length === positionals, `expected ${positionals} positional arguments`);
  for (const [key, required] of Object.entries(options)) {
    requireCheck(!required || Object.hasOwn(parsed.values, key), `missing --${key}`);
  }
  return parsed;
}

const PLATFORM_SCRIPTS = {
  linux: ["common.sh", "diagnose.sh", "install.sh", "nexcab-service.sh", "uninstall.sh"],
  windows: ["common.ps1", "diagnose.ps1", "install.ps1", "nexcab-service.ps1", "uninstall.ps1"],
};

function expectedDependencies(platform, build) {
  // Derive first-party names without Cargo or any data from the archive.
  const lock = readRootLock();
  const members = parseToml(lock.toString("utf8")).package
    .filter((entry) => !Object.hasOwn(entry, "source") && entry.name.startsWith("nexcab-"))
    .map((entry) => entry.name)
    .sort();
  const { dependenciesText } = require("../build/package.js");
  return Buffer.from(dependenciesText({ members }, digest(lock), platform, build));
}

function checkSensitive(files) {
  for (const data of files.values()) {
    requireCheck(!SENSITIVE.test(data.toString("latin1")), "sensitive content");
  }
}

function packageInventory(platform) {
  const suffix = platform === "windows" ? ".exe" : "";
  const modes = {
    [`bin/nexcab${suffix}`]: "0755",
    [`bin/nexcabd${suffix}`]: "0755",
    "README.md": "0644",
    "DEPENDENCIES.md": "0644",
    LICENSE: "0644",
  };
  const sources = Object.fromEntries(PLATFORM_SCRIPTS[platform].map((name) => [name, `scripts/build/packaging/${platform}/${name}`]));
  for (const name of Object.keys(sources)) modes[name] = "0755";
  if (platform === "windows") {
    sources["NexCabService.cs"] = "scripts/build/packaging/windows/NexCabService.cs";
    modes["NexCabService.cs"] = "0644";
  }
  return { modes, sources };
}

function metadataPermissions(name, mode) {
  // Neither metadata file can carry its own mode in manifest.files.
  if (name === "manifest.json" || name === "SHA256SUMS") {
    requireCheck(mode === 0o644, `metadata permissions: ${name}`);
  }
}

async function contents(archive, platform) {
  const raw = fs.readFileSync(archive);
  const entries = await (platform === "linux" ? readTarGz(raw, { distribution: true }) : readZip(raw));
  const files = new Map();
  for (const { name, mode, type, data, attributes } of entries) {
    if (platform === "linux" && type === "directory") {
      requireCheck(mode === 0o755, "directory permissions");
      continue;
    }
    requireCheck(type === "file", "unexpected archive member");
    metadataPermissions(name, platform === "windows" ? attributes >>> 16 : mode);
    requireCheck(!files.has(name), "duplicate package member");
    files.set(name, data);
  }
  return files;
}

async function verifyInventory(archive, platform, inspectBuild) {
  const env = { PATH: process.env.PATH, TMPDIR: path.dirname(archive), NODE_PATH: process.env.NODE_PATH };
  const result = spawnSync(process.execPath, [
    path.join(ROOT, "scripts/build/package.js"), "--verify", archive, "--platform", platform, "--arch", "x86_64",
  ], { cwd: ROOT, env, timeout: 120_000 });
  requireCheck(result.status === 0, "package.js verification failed");
  const files = await contents(archive, platform);
  const { modes, sources } = packageInventory(platform);
  const manifest = parseStrictJson(files.get("manifest.json"));
  requireCheck(
    equal(manifest.license, { file: "LICENSE", spdx: "MIT" })
    && equal(files.get("LICENSE"), fs.readFileSync(path.join(ROOT, "LICENSE"))),
    "missing or invalid MIT license",
  );
  requireCheck(sameKeys(files.keys(), [...Object.keys(modes), "manifest.json", "SHA256SUMS"]), "package inventory");
  for (const [name, source] of Object.entries(sources)) {
    requireCheck(equal(fs.readFileSync(path.join(ROOT, source)), files.get(name)), `packaged source differs: ${name}`);
  }
  checkSensitive(files);
  const sums = [...files].filter(([name]) => name !== "SHA256SUMS")
    .map(([name, data]) => `${digest(data)}  ${name}\n`).sort().join("");
  requireCheck(equal(files.get("SHA256SUMS"), Buffer.from(sums)), "SHA256SUMS");
  const actual = Object.fromEntries(manifest.files.map((entry) => [entry.path, entry.mode]));
  requireCheck(equal(actual, modes), "file permissions");
  requireCheck(manifest.product === "nexcab" && manifest.arch === "x86_64" && !Object.hasOwn(manifest, "upgrade"),
    "unexpected product or upgrade fixture");
  // A development summary can supply independently inspected cross-build imports.
  // Formal rehearsal always checks the original native notice byte for byte.
  const build = await inspectBuild?.(files, manifest);
  requireCheck(equal(files.get("DEPENDENCIES.md"), expectedDependencies(platform, build)), "third-party notices differ");
  return manifest;
}

async function inspect(archive, platform, release, sha256, lock, nativeVersions) {
  const manifest = await verifyInventory(archive, platform);
  for (const field of ["version", "channel"]) {
    requireCheck(manifest[field] === release[field], `package ${field}`);
  }
  const source = manifest.source;
  requireCheck(["rustc", "cargo"].every((key) => typeof source?.toolchain?.[key] === "string" &&
    source.toolchain[key].trim().length > 0), "missing build toolchain");
  requireCheck(source.lock_sha256 === lock && source.build.binary_source === "build", "lockfile or build source");
  let display = release.version;
  if (release.channel === "release") {
    requireCheck(equal(source.git, { head: release.source_commit, tree: release.source_tree, dirty: false }), "source mismatch");
  } else {
    requireCheck(equal(source.git, { head: "unknown", tree: "unknown", dirty: null }), "snapshot must come from an isolated archive");
    display += "+dev.unknown";
  }
  const expected = { nexcab: `nexcab ${display}`, nexcabd: `nexcabd ${display}` };
  requireCheck(equal(source.binaries, expected), "manifest versions");
  if (nativeVersions !== null) requireCheck(equal(nativeVersions, expected), "native versions");
  return { platform, sha256, versions: expected, toolchain: source.toolchain, files: manifest.files.length };
}

function snapshot(directory, name, data, sha256) {
  const archive = path.join(directory, name);
  fs.writeFileSync(archive, data);
  fs.writeFileSync(`${archive}.sha256`, `${sha256}  ${name}\n`);
  return archive;
}

async function rehearse(manifest, trust, pin, tag) {
  const receipt = JSON.parse(pinned(trust, pin));
  const release = JSON.parse(pinned(manifest, receipt.manifest_sha256));
  const version = cargoVersion();
  const lock = digest(readRootLock());
  requireCheck(/^\d+\.\d+\.\d+$/.test(version) && release.version === version
    && tag === release.tag && tag === `v${version}`, "formal version or simulated tag");
  requireCheck(["dev", "release"].includes(release.channel), "candidate is not formal");
  requireCheck(objectId(release.source_tree) && receipt.source_tree === release.source_tree, "source tree");
  if (release.channel === "dev") {
    requireCheck(release.source_commit === null, "snapshot cannot claim a commit");
  } else {
    requireCheck(objectId(release.source_commit), "source commit");
  }
  requireCheck(objectId(receipt.baseline_commit), "trusted baseline");
  requireCheck(Array.isArray(receipt.used_tags) && !receipt.used_tags.includes(tag), "duplicate tag or missing ledger");
  const approvals = ["review", "qa", "owner"].map((role) => release.approvals[role]);
  requireCheck(approvals.every((value) => typeof value === "string" && value.trim()) && new Set(approvals).size === 3,
    "independent approvals");
  const packages = release.packages;
  requireCheck(packages.length === 2 && sameKeys(packages.map((entry) => entry.platform), Object.keys(PLATFORMS)),
    "platform coverage");
  const report = receipt.version_check;
  requireCheck(report.mode === "pr" && report.ok === true && report.checks.every((check) => check.ok === true),
    "S2 PR checks");
  const checks = new Map(report.checks.map((check) => [check.object, check]));
  const required = ["change-declaration", "member-version-inheritance", "nexcab-version",
    "nexcabd-version", "sample-and-contract-drift", "workspace-version"];
  requireCheck(required.every((key) => checks.has(key)), "incomplete S2 report");
  requireCheck(checks.get("workspace-version").actual === version
    && checks.get("sample-and-contract-drift").baseline === `baseline ${receipt.baseline_commit}`,
    "S2 baseline or workspace version");
  const summaries = await withTemporaryDirectory("nexcab-rehearsal-", async (directory) => {
    const checked = [];
    for (const record of packages) {
      const platform = record.platform;
      const evidence = receipt.accepted[platform];
      const name = `nexcab-${version}-${platform}-x86_64.${PLATFORMS[platform]}`;
      requireCheck(record.path === name && record.arch === "x86_64" && record.version === version, "package identity");
      requireCheck(record.sha256 === evidence.sha256 && record.sha256 === evidence.rebuild_sha256, "acceptance or rebuild mismatch");
      const archive = pinned(path.join(path.dirname(manifest), name), record.sha256);
      requireCheck(archive.length === record.size, "package size");
      const file = snapshot(directory, name, archive, record.sha256);
      requireCheck(evidence.native_versions !== null && typeof evidence.native_versions === "object"
        && !Array.isArray(evidence.native_versions), "missing native versions");
      checked.push(await inspect(file, platform, release, record.sha256, lock, evidence.native_versions));
    }
    return checked;
  });
  return {
    offline_checks: true, release_authorized: false, tag, source_tree: release.source_tree, packages: summaries,
    pending: ["final commit and tag verification", "external authority and publication approval"],
  };
}

function objectId(value) {
  return typeof value === "string" && /^[0-9a-f]{40}$/.test(value) && value.length === 40;
}

async function main() {
  let values;
  try {
    ({ values } = parseCli(process.argv.slice(2), {
      options: { manifest: true, trust: true, "trust-sha256": true, tag: true },
    }));
    if (values.help) {
      console.log("Usage: node scripts/release/rehearse.js --manifest PATH --trust PATH --trust-sha256 DIGEST --tag TAG");
      return;
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
    return;
  }
  try {
    console.log(JSON.stringify(await rehearse(values.manifest, values.trust, values["trust-sha256"], values.tag)));
    console.error("离线核对通过，仍禁止发布。待核实正式提交、标签及发布授权。");
  } catch (error) {
    console.log(JSON.stringify({ offline_checks: false, release_authorized: false, error: error.message }));
    process.exitCode = 1;
  }
}

if (require.main === module) main();

module.exports = {
  ROOT, PLATFORMS, cargoVersion, digest, expectedDependencies, inspect, objectId,
  packageInventory, parseCli, pinned, readRootLock, rehearse, requireCheck, sameKeys,
  snapshot, verifyInventory, withTemporaryDirectory,
};
