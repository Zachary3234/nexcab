"use strict";

// Standalone protected entry. No code or paths from the candidate checkout.
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { isDeepStrictEqual: equal } = require("node:util");

const VERSION = "0.1.0";
const TAG = `v${VERSION}`;
const VERSIONS = {
  node: "1.0", enrollment: "1.0", admin: "1.0",
  capabilities: { tcp: 1, "tcp.complete": 1, websocket: 1 },
  sqlite: { application_id: "0x4E584342", user_version: 1 },
};
const ROLES = ["review", "qa", "owner"];
const TARGETS = {
  linux: { extension: "tar.gz", target: "x86_64-unknown-linux-musl", rust: "1.100.1", files: 10 },
  windows: { extension: "zip", target: "x86_64-pc-windows-msvc", rust: "1.100.0", files: 11 },
};
const MAX_BYTES = 48 * 1024;

function check(ok) {
  if (!ok) throw new Error("invalid release evidence");
}

function sha(data) {
  return createHash("sha256").update(data).digest("hex");
}

function matches(value, pattern) {
  return typeof value === "string" && pattern.test(value);
}

const digest = (value) => matches(value, /^[0-9a-f]{64}$/);
const commit = (value) => matches(value, /^[0-9a-f]{40}$/);
const id = (value) => matches(value, /^[1-9][0-9]*(?![\s\S])/);

// External records retain the bytes already checked by first.js.
function record(raw, pin) {
  check(typeof raw === "string" && Buffer.from(raw).toString("utf8") === raw);
  if (pin !== undefined) check(sha(raw) === pin);
  const value = JSON.parse(raw);
  check(value && typeof value === "object" && !Array.isArray(value));
  return value;
}

function utc(value) {
  check(matches(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/));
  const ms = Date.parse(value);
  check(Number.isFinite(ms) && new Date(ms).toISOString() === value.replace(/(\d\d:\d\d:\d\d)Z$/, "$1.000Z"));
  return ms;
}

function ruleAudit(rules, audit) {
  check(Array.isArray(rules) && rules.length && rules.every(id) && new Set(rules).size === rules.length);
  check(Array.isArray(audit) && audit.length === rules.length);
  const pending = new Set(rules);
  let integration = false;
  for (const entry of audit) {
    check(equal(Object.keys(entry).sort(), ["bypass_actors", "id", "updated_at"]) && pending.delete(entry.id));
    utc(entry.updated_at);
    const actors = entry.bypass_actors;
    check(Array.isArray(actors) && actors.length <= 1);
    if (!actors.length) continue;
    const [actor] = actors;
    check(!integration && equal(Object.keys(actor).sort(), ["actor_id", "actor_type", "bypass_mode"])
      && actor.actor_type === "Integration" && Number.isSafeInteger(actor.actor_id) && actor.actor_id > 0
      && actor.bypass_mode === "always");
    integration = true;
  }
}

function authorize(packet, request) {
  const { phase, repository, repository_id, run_id, manifest_sha256, control_commit, now } = request;
  const expected = { phase, repository, repository_id, run_id, manifest_sha256, control_commit };
  const fields = [...Object.keys(expected), "expires_at", "authorization", "run_attempt", "artifact_id",
    "artifact_digest", "summary_sha256", "tag_ruleset_ids", "tag_rule_audit", "draft_release_id",
    "public_visibility_approved", "controlled_artifacts_cleared",
    "manifest", "inputs", "reset", ...ROLES, "ledger", "preflight_state", "verification_state", "preflight", "verification"];
  check(equal(Object.keys(packet).sort(), fields.sort()));
  check(Object.entries(expected).every(([key, value]) => packet[key] === value));
  check(["tag", "stage", "activate"].includes(phase) && typeof repository === "string"
    && id(repository_id) && id(run_id) && digest(manifest_sha256) && commit(control_commit));
  const expiry = utc(packet.expires_at);
  const activate = phase === "activate";
  check(Number.isSafeInteger(now) && now < expiry);
  // The custodian disables and drains packaging before clearing artifacts
  // and approving visibility. The controller verifies the live state.
  check(packet.authorization === "approved" && packet.public_visibility_approved === activate
    && packet.controlled_artifacts_cleared === activate);
  check(id(packet.run_attempt) && id(packet.artifact_id) && digest(packet.summary_sha256)
    && matches(packet.artifact_digest, /^sha256:[0-9a-f]{64}$/));
  ruleAudit(packet.tag_ruleset_ids, packet.tag_rule_audit);
  const draft = packet.draft_release_id;
  check(draft === null ? phase !== "activate" : phase !== "tag" && id(draft));
}

function approvals(packet, release) {
  const inputs = record(packet.inputs);
  const { group, approval_sha256, frozen_sha256, declaration_sha256, candidate_manifest_sha256 } = inputs;
  const { source_commit, source_tree, tag, approvals } = release;
  const binding = { group, tag, source_commit, source_tree, manifest_sha256: packet.manifest_sha256 };
  check(equal(Object.keys(approvals).sort(), [...ROLES].sort()));
  check(typeof group === "string" && group.trim() && commit(source_commit) && commit(source_tree));
  check(tag === TAG && release.channel === "release" && release.version === VERSION
    && equal(release.versions, VERSIONS) && (!Object.hasOwn(release, "lock_sha256") || digest(release.lock_sha256)));
  check([frozen_sha256, declaration_sha256, candidate_manifest_sha256, inputs.receipt_sha256, inputs.reset_sha256]
    .every(digest));
  check(equal(Object.keys(approval_sha256).sort(), [...ROLES].sort()));
  const reset = record(packet.reset, inputs.reset_sha256);
  check(reset.decision === "approved" && equal(reset.binding, binding));
  for (const key of ["frozen_sha256", "declaration_sha256", "candidate_manifest_sha256", "approval_sha256"]) {
    check(equal(reset[key], inputs[key]));
  }
  const actors = new Set();
  const ids = new Set();
  for (const role of ROLES) {
    const approval = record(packet[role], approval_sha256[role]);
    check(approval.role === role && approval.id === approvals[role] && approval.decision === "approved"
      && equal(approval.binding, binding) && typeof approval.id === "string" && approval.id.trim());
    // Match the actor normalization in first.js, including the dotless i.
    const actor = approval.actor.replace(/^[\p{White_Space}\x1c-\x1f]+|[\p{White_Space}\x1c-\x1f]+$/gu, "")
      .split("\u0131").map((part) => part.toLowerCase().toUpperCase()).join("\u0131");
    check(actor && !actors.has(actor) && !ids.has(approval.id));
    actors.add(actor);
    ids.add(approval.id);
  }
  return binding;
}

function evidence(packet, binding, packages) {
  const inputs_sha256 = sha(packet.inputs);
  const common = { binding, inputs_sha256 };
  const before = { ...common, remote_tag_target: null };
  const after = { ...common, remote_tag_target: binding.source_commit };
  const reserved = { state: "preflight-verified", reset: "reset-reserved" };
  const preflightPin = packet.preflight.state_sha256;
  check(digest(preflightPin));
  const preflight = record(packet.preflight_state, preflightPin);
  check(equal(preflight, { ...before, state: "none", reset: "reset-available" })
    || equal(preflight, { ...before, ...reserved }));
  const report = { ...common, packages, checks_passed: true, release_authorized: false };
  check(equal(packet.preflight, { ...report, phase: "release-preflight", state_sha256: preflightPin }));
  const ledger = record(packet.ledger);
  if (packet.phase === "tag") {
    check(packet.verification === null && packet.verification_state === null && equal(ledger, { ...before, ...reserved }));
    return;
  }
  const verificationPin = packet.verification.state_sha256;
  check(digest(verificationPin));
  check(equal(record(packet.verification_state, verificationPin), { ...after, state: "tag-created", reset: "reset-reserved" }));
  check(equal(packet.verification, { ...report, phase: "release-verify", state_sha256: verificationPin }));
  if (packet.phase === "activate") {
    check(equal(ledger, { ...after, state: "published", reset: "reset-consumed" }));
  } else {
    const allowed = packet.draft_release_id === null ? ["verified"] : ["uploading", "partial"];
    check(allowed.some((state) => equal(ledger, { ...after, state, reset: "reset-reserved" })));
  }
}

function inventory(directory, release, pin) {
  directory = path.resolve(directory);
  check(fs.lstatSync(directory).isDirectory());
  const names = new Set(fs.readdirSync(directory));
  check(names.size === 6);
  const assets = new Map();
  // Only open fixed names. Upload the checked buffers, never reopen a file.
  function read(name, length) {
    check(names.delete(name));
    const file = path.join(directory, name);
    const stat = fs.lstatSync(file);
    check(stat.isFile() && stat.nlink === 1 && stat.size > 0);
    check(length === undefined ? stat.size <= MAX_BYTES : stat.size === length);
    const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
    const fd = fs.openSync(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    try {
      const opened = fs.fstatSync(fd);
      check(opened.isFile() && opened.dev === stat.dev && opened.ino === stat.ino
        && opened.size === stat.size && opened.nlink === 1);
      const bytes = fs.readFileSync(fd);
      check(bytes.length === stat.size);
      assets.set(name, bytes);
      return bytes;
    } finally {
      fs.closeSync(fd);
    }
  }
  const raw = read("summary.json");
  check(sha(raw) === pin);
  const summary = JSON.parse(raw);
  const { source_commit, source_tree, packages } = release;
  const { lock_sha256 } = summary;
  check(digest(summary.inputs_sha256) && digest(lock_sha256) && Array.isArray(packages) && packages.length === 2);
  check(!Object.hasOwn(release, "lock_sha256") || release.lock_sha256 === lock_sha256);
  const reports = new Map();
  const records = [];
  let sums = "";
  for (const [platform, { extension, target, rust, files }] of Object.entries(TARGETS)) {
    const name = `nexcab-${VERSION}-${platform}-x86_64.${extension}`;
    const pkg = packages.find((entry) => entry.platform === platform);
    check(pkg.path === name && pkg.arch === "x86_64" && pkg.version === VERSION && digest(pkg.sha256));
    const { size: bytes, sha256 } = pkg;
    check(Number.isSafeInteger(bytes) && sha(read(name, bytes)) === sha256);
    const line = `${sha256}  ${name}\n`;
    sums += line;
    const side = read(`${name}.sha256`, line.length);
    check(side.equals(Buffer.from(line)));
    const { build_args, toolchain } = summary.packages[records.length];
    const args = `cargo build --locked --bins --target ${target} --release`;
    check(["", " --offline"].some((mode) => build_args === `${args}${mode} --message-format=json-render-diagnostics`));
    for (const tool of ["rustc", "cargo"]) {
      const value = toolchain[tool];
      check(matches(value, /^[ -~]+$/) && value.trim() === value && equal(value.split(" ", 2), [tool, rust]));
    }
    const versions = { nexcab: `nexcab ${VERSION}`, nexcabd: `nexcabd ${VERSION}` };
    const tools = { rustc: toolchain.rustc, cargo: toolchain.cargo };
    reports.set(platform, { platform, sha256, versions, toolchain: tools, files });
    records.push({
      platform, arch: "x86_64", version: VERSION, path: name, bytes, sha256,
      sidecar: { path: `${name}.sha256`, bytes: side.length, sha256: sha(side) },
      target, toolchain: tools, build_args, cross: false, native_versions: versions, version_read_back: true,
      rebuild: { bytes, sha256, identical: true },
    });
  }
  check(read("SHA256SUMS", sums.length).equals(Buffer.from(sums)));
  const expected = {
    channel: "release", version: VERSION, source_commit, source_tree, dirty: false,
    inputs_sha256: summary.inputs_sha256, lock_sha256, release_authorized: false, packages: records,
  };
  // Require the exact bytes emitted by summary.js, including field order and LF.
  check(raw.equals(Buffer.from(`${JSON.stringify(expected, null, 2)}\n`)));
  return { assets, lock_sha256, reports: packages.map(({ platform }) => reports.get(platform)) };
}

function readPacket(raw, pin, request) {
  check(typeof raw === "string" && Buffer.byteLength(raw) <= MAX_BYTES && digest(pin));
  const packet = record(raw, pin);
  // Require a lossless round trip for the outer packet, including duplicate keys and number spelling.
  const text = raw.endsWith("\n") ? raw.slice(0, -1) : raw;
  check(text === JSON.stringify(packet) || text === JSON.stringify(packet, null, 2));
  authorize(packet, request);
  const release = record(packet.manifest, packet.manifest_sha256);
  return { packet, binding: approvals(packet, release), release };
}

function verifyPacket(raw, pin, request) {
  try {
    const { packet, binding } = readPacket(raw, pin, request);
    return { packet, binding };
  } catch {
    // JSON errors can contain protected input.
    throw new Error("Release custody verification failed");
  }
}

function verifyCustody(raw, pin, request, directory) {
  try {
    const { packet, binding, release } = readPacket(raw, pin, request);
    const { assets, reports, lock_sha256 } = inventory(directory, release, packet.summary_sha256);
    evidence(packet, binding, reports);
    return { packet, binding, assets, lock_sha256 };
  } catch {
    // JSON and filesystem exceptions can contain protected input or untrusted names.
    throw new Error("Release custody verification failed");
  }
}

module.exports = { verifyPacket, verifyCustody };

function offline(args) {
  const keys = ["packet", "packet-sha256", "bundle", "phase", "repository",
    "repository-id", "run-id", "manifest-sha256", "control-commit"];
  const { values, tokens } = require("node:util").parseArgs({
    args, tokens: true, options: Object.fromEntries(keys.map((key) => [key, { type: "string" }])),
  });
  check(tokens.length === keys.length && keys.every((key) => values[key]));
  check(matches(values.repository, /^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/));
  const packet = values.packet;
  const stat = fs.lstatSync(packet);
  check(stat.isFile() && stat.size > 0 && stat.size <= MAX_BYTES);
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  const fd = fs.openSync(packet, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  let raw;
  try {
    const opened = fs.fstatSync(fd);
    check(opened.isFile() && stat.dev === opened.dev && stat.ino === opened.ino && stat.size === opened.size);
    const bytes = fs.readFileSync(fd);
    check(bytes.length === stat.size && require("node:buffer").isUtf8(bytes));
    raw = bytes.toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
  const request = {
    phase: values.phase, repository: values.repository, repository_id: values["repository-id"],
    run_id: values["run-id"], manifest_sha256: values["manifest-sha256"],
    control_commit: values["control-commit"], now: Date.now(),
  };
  verifyCustody(raw, values["packet-sha256"], request, values.bundle);
  // The report is intentionally insufficient for a remote authorization.
  return { phase: request.phase, checks_passed: true, release_authorized: false, remote_checked: false };
}

if (require.main === module) {
  try {
    console.log(JSON.stringify(offline(process.argv.slice(2))));
  } catch {
    console.error("Offline custody check failed. Check the independent pins, phase, packet and bundle.");
    process.exitCode = 1;
  }
}
