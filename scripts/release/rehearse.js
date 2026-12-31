"use strict";

// Read-only checks shared by local package preflight and release summary.
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isDeepStrictEqual: equal, parseArgs } = require("node:util");
const { readTarGz, readZip } = require("../lib/archive.js");
const { parseStrictJson, parseToml } = require("../lib/metadata.js");
const { releaseUpgrade } = require("../lib/upgrade.js");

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
  requireCheck(isDigest(expected), "untrusted digest");
  const expectedStat = fs.lstatSync(file, { throwIfNoEntry: false });
  requireCheck(expectedStat?.isFile(), "missing regular input");
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  const fd = fs.openSync(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  let data;
  try {
    const opened = fs.fstatSync(fd);
    requireCheck(opened.isFile() && opened.dev === expectedStat.dev && opened.ino === expectedStat.ino
      && opened.size === expectedStat.size, "input changed");
    data = fs.readFileSync(fd);
    requireCheck(data.length === opened.size, "input size changed");
  } finally {
    fs.closeSync(fd);
  }
  requireCheck(digest(data) === expected, "untrusted digest");
  return data;
}

function isDigest(value) {
  return typeof value === "string" && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
}

function decimalSize(number) {
  return /^(?:0|[1-9][0-9]*)$/.test(number) && Number.isSafeInteger(Number(number));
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
    allowPositionals: positionals > 0, tokens: true,
  });
  const names = parsed.tokens.filter(({ kind }) => kind === "option").map(({ name }) => name);
  requireCheck(new Set(names).size === names.length, "duplicate option");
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
  const manifest = parseStrictJson(files.get("manifest.json"), (parts, number) => {
    if (parts.length === 3 && parts[0] === "files" && Number.isInteger(parts[1]) && parts[2] === "size") {
      requireCheck(decimalSize(number), "integer member size");
    }
  });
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
  requireCheck(manifest.product === "nexcab" && manifest.arch === "x86_64"
    && equal(manifest.upgrade, releaseUpgrade(manifest.channel, manifest.version)),
    "unexpected product or upgrade fixture");
  // A development summary can supply independently inspected cross-build imports.
  // Formal rehearsal always checks the original native notice byte for byte.
  const build = await inspectBuild?.(files, manifest);
  requireCheck(equal(files.get("DEPENDENCIES.md"), expectedDependencies(platform, build)), "third-party notices differ");
  return manifest;
}

async function inspect(archive, platform, release, sha256, lock) {
  const manifest = await verifyInventory(archive, platform);
  for (const field of ["version", "channel"]) {
    requireCheck(manifest[field] === release[field], `package ${field}`);
  }
  const source = manifest.source;
  requireCheck(["rustc", "cargo"].every((key) => typeof source?.toolchain?.[key] === "string" &&
    source.toolchain[key].trim().length > 0), "missing build toolchain");
  requireCheck(source.lock_sha256 === lock && source.build.binary_source === "build", "lockfile or build source");
  requireCheck(equal(source.git, { head: "unknown", tree: "unknown", dirty: null }), "snapshot must come from an isolated archive");
  const display = `${release.version}+dev.unknown`;
  const expected = { nexcab: `nexcab ${display}`, nexcabd: `nexcabd ${display}` };
  requireCheck(equal(source.binaries, expected), "manifest versions");
  return { platform, sha256, versions: expected, toolchain: source.toolchain, files: manifest.files.length };
}

function snapshot(directory, name, data, sha256) {
  const archive = path.join(directory, name);
  fs.writeFileSync(archive, data);
  fs.writeFileSync(`${archive}.sha256`, `${sha256}  ${name}\n`);
  return archive;
}

function objectId(value) {
  return typeof value === "string" && /^[0-9a-f]{40}$/.test(value) && value.length === 40;
}

module.exports = {
  ROOT, PLATFORMS, cargoVersion, digest, expectedDependencies, inspect, objectId, packageInventory, parseCli, pinned,
  readRootLock, requireCheck, sameKeys, snapshot, verifyInventory, withTemporaryDirectory,
};
