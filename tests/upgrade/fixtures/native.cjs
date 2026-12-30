"use strict";

// Compile the test-only driver once. The package itself always contains the
// two normal binaries and never sees this driver or its checkpoint protocol.
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { withDatabase } = require("./database.cjs");

const root = path.resolve(__dirname, "../../..");
let driver;

function testExecutable() {
  if (driver) return driver;
  const args = ["test", "--locked", "-p", "nexcab-daemon", "--bin", "nexcabd", "--no-run", "--message-format=json"];
  if (process.env.NEXCAB_TEST_PROFILE === "release") args.push("--release");
  const built = spawnSync("cargo", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (built.error) throw built.error;
  const records = built.stdout.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line));
  const artifact = records.find((row) => row.reason === "compiler-artifact" && row.target.name === "nexcabd" && row.profile.test && row.executable);
  if (built.status !== 0 || !artifact) {
    throw new Error("native fixture build failed\n" + built.stderr + records.map((r) => r.message?.rendered || "").join(""));
  }
  driver = artifact.executable;
  return driver;
}

const options = ["--ignored", "--exact", "maintenance::fixture::drive", "--nocapture", "--quiet"];

function requestOptions(request, opts) {
  return { ...opts, env: { ...opts.env, NEXCAB_TEST_REQUEST: JSON.stringify(request) } };
}

function invoke(request, opts = {}) {
  const child = spawnSync(testExecutable(), options, requestOptions(request, {
    cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 180000, env: process.env, ...opts,
  }));
  if (child.error) throw child.error;
  child.stdout = child.stdout.replace(/^\s*running 1 test\s*\n/, "");
  return child;
}

function spawnNative(args, opts = {}) {
  return spawn(testExecutable(), options, requestOptions({ args }, { env: process.env, ...opts }));
}

function runNative(args, opts) {
  return invoke({ args }, opts);
}

function callNative(request, env = {}) {
  const child = invoke(request, { env: { ...process.env, ...env } });
  let response;
  try {
    response = JSON.parse(child.stdout);
  } catch (error) {
    throw new Error("native test driver failed: " + child.stdout + child.stderr, { cause: error });
  }
  if (child.status !== 0) throw Object.assign(new Error(response.message), { exitClass: response.exit_class });
  return response.result;
}

// Independent observers for the published files and the instance lease.
function probeInstanceLock(file) {
  if (!fs.existsSync(file)) return "free";
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const result = spawnSync("flock", ["-n", "3"], { stdio: ["ignore", "ignore", "ignore", fd] });
    return result.status === 0 ? "free" : result.status === 1 ? "held" : "unavailable";
  } finally {
    fs.closeSync(fd);
  }
}

function dbInfo(file) {
  return withDatabase(file, { readOnly: true }, (db) => db.prepare("PRAGMA user_version").get());
}

function verifyDb(file) {
  return withDatabase(file, { readOnly: true }, (db) => ({
    tables: db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name").all().map((row) => row.name),
  }));
}

const ENGINE = Object.freeze({
  EXIT_OK: 0, EXIT_INTERNAL: 1, EXIT_REJECTED: 2, EXIT_BLOCKED: 3, EXIT_MANUAL: 4,
  TOOL: "nexcab update", UPGRADE_LOCK: ".upgrade-lock", READY_TIMEOUT_MS: 30000,
  APPLICATION_ID: 0x4e584342, probeInstanceLock, dbInfo, verifyDb,
  PROTECTED_TABLES: [
    "local_aliases", "directory_snapshots", "peers", "relations", "invites", "enrollment_operations",
    "grant_tombstones", "local_directory_publications", "remote_directory_watermarks",
    "remote_directory_projections", "peer_dial_addresses", "tcp_mappings",
  ],
});

module.exports = { ENGINE, spawnNative, runNative, callNative };
