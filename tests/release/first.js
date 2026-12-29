"use strict";

// Read-only checks for the first release. No network, signing, or ledger writes.
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { isDeepStrictEqual: equal } = require("node:util");
const { parseStrictJson, parseToml } = require("../../scripts/metadata.js");

const { ROOT, digest, objectId, parseCli, pinned, rehearse, requireCheck, sameKeys } = require("./rehearse.js");

const TAG = "v0.1.0";
const VERSIONS = {
  node: "1.0", enrollment: "1.0", admin: "1.0",
  capabilities: { tcp: 1, "tcp.complete": 1, websocket: 1 },
  sqlite: { application_id: "0x4E584342", user_version: 1 }, aliases: 1,
};
const PREFLIGHT = { none: "reset-available", "preflight-verified": "reset-reserved" };
const VERIFY = { "tag-created": "reset-reserved" };
const OFFLINE = {
  ...process.env,
  GIT_NO_LAZY_FETCH: "1", GIT_NO_REPLACE_OBJECTS: "1", GIT_OPTIONAL_LOCKS: "0",
  CARGO_NET_OFFLINE: "true", RUSTUP_AUTO_INSTALL: "0",
};
const ROLES = ["review", "qa", "owner"];
const RESET_KEYS = ["frozen_sha256", "declaration_sha256", "candidate_manifest_sha256", "approval_sha256"];

function git(...args) {
  return execFileSync("git", ["--no-optional-locks", "--no-replace-objects", ...args], {
    cwd: ROOT, env: OFFLINE, timeout: 30_000, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function read(file, pin, packageSizeError) {
  return parseStrictJson(pinned(file, pin), (parts, number) => {
    if (packageSizeError && parts.length === 3 && parts[0] === "packages"
        && Number.isInteger(parts[1]) && parts[2] === "size") {
      requireCheck(/^[1-9][0-9]*$/.test(number) && Number.isSafeInteger(Number(number)), packageSizeError);
    }
    if (packageSizeError === "integer package size" && parts[0] === "versions") {
      requireCheck(/^[0-9]+$/.test(number), "first-release versions");
    }
  });
}

function source(queryGit, commit, tree, baseline, candidate, after) {
  requireCheck([commit, tree, baseline, candidate].every(objectId), "invalid object id");
  requireCheck(queryGit("rev-parse", "--is-shallow-repository") === "false"
    && fs.realpathSync(queryGit("rev-parse", "--show-toplevel")) === ROOT
    && !queryGit("status", "--porcelain", "--untracked-files=normal"), "full clean checkout");
  requireCheck(queryGit("rev-parse", "--verify", "HEAD") === commit
    && queryGit("rev-parse", "--verify", "HEAD^{tree}") === tree, "release source");
  queryGit("merge-base", "--is-ancestor", baseline, "HEAD");
  requireCheck(candidate !== commit, "candidate is not the formal commit");
  queryGit("merge-base", "--is-ancestor", candidate, "HEAD");
  const ref = `refs/tags/${TAG}`;
  if (after) {
    requireCheck(queryGit("rev-parse", "--verify", `${ref}^{commit}`) === commit, "local tag target");
  } else {
    try {
      queryGit("show-ref", "--verify", "--quiet", ref);
    } catch (error) {
      if (error.status !== 1) throw error;
      return;
    }
    throw new Error("local tag already exists");
  }
}

function registration(queryGit, candidate) {
  const { version, source_commit: commit, packages } = candidate;
  requireCheck(typeof version === "string" && /^0\.1\.0-rc\.[1-9][0-9]*(?![\s\S])/.test(version)
    && candidate.channel === "candidate" && candidate.tag === `v${version}`, "candidate identity");
  const cargo = parseToml(queryGit("show", `${commit}:Cargo.toml`));
  requireCheck(cargo.workspace.package.version === version
    && queryGit("rev-parse", `${commit}^{tree}`) === candidate.source_tree, "candidate source");
  requireCheck(packages.length === 2 && sameKeys(packages.map((pkg) => pkg.platform), ["linux", "windows"]),
    "candidate platforms");
  for (const pkg of packages) {
    requireCheck(pkg.arch === "x86_64" && pkg.version === version && typeof pkg.sha256 === "string"
      && pkg.sha256.length === 64 && /^[0-9a-f]{64}$/.test(pkg.sha256)
      && Number.isSafeInteger(pkg.size) && pkg.size > 0, "candidate package");
  }
}

function within(parent, child) {
  const relative = path.relative(parent, child);
  return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function versionCheck(mode, folder, manifest, binaries) {
  // Only the operator chooses executable paths. Never take them from a record or archive.
  const directory = fs.realpathSync(binaries);
  requireCheck(!within(fs.realpathSync(path.dirname(manifest)), directory) && !within(folder, directory),
    "use independent native build outputs");
  const args = [
    path.join(ROOT, "scripts/check-versions.js"), "--mode", mode, "--json", "--check-ci",
    "--frozen", path.join(folder, "frozen.json"), "--declaration", path.join(folder, "declaration.json"),
  ];
  for (const name of ["nexcab", "nexcabd"]) {
    const binary = path.join(directory, name);
    requireCheck(fs.lstatSync(binary, { throwIfNoEntry: false })?.isFile(), "native build output required");
    args.push(`--bin-${name}`, binary);
  }
  if (mode === "tag") args.push("--tag", TAG, "--manifest", fs.realpathSync(manifest));
  const run = spawnSync(process.execPath, args, { cwd: ROOT, env: OFFLINE, timeout: 180_000 });
  requireCheck(run.status === 0, `${mode} version check failed`);
  const report = JSON.parse(run.stdout);
  requireCheck(report.mode === mode && report.ok === true && report.checks.length > 0
    && report.checks.every((entry) => entry.ok === true), "version report");
  return report;
}

function approvals(folder, inputs, release, binding) {
  const actors = new Set();
  for (const role of ROLES) {
    const approval = read(path.join(folder, `${role}.json`), inputs.approval_sha256[role]);
    requireCheck(approval.role === role && approval.id === release.approvals[role]
      && equal(approval.binding, binding) && approval.decision === "approved", "final approval binding");
    const actor = approval.actor.replace(/^[\p{White_Space}\x1c-\x1f]+|[\p{White_Space}\x1c-\x1f]+$/gu, "")
      // The dotless i has no default Unicode case fold.
      .split("\u0131").map((part) => part.toLowerCase().toUpperCase()).join("\u0131");
    requireCheck(actor && !actors.has(actor), "distinct approval actors");
    actors.add(actor);
  }
}

async function check(phase, manifest, state, pin, inputsPin, devBin, releaseBin, services = {}) {
  const { queryGit = git, checkVersion = versionCheck, checkPackages = rehearse } = services;
  const after = phase === "release-verify";
  requireCheck(after || phase === "release-preflight", "unknown phase");
  const folder = fs.realpathSync(path.dirname(state));
  const stage = fs.realpathSync(path.dirname(manifest));
  requireCheck(!within(ROOT, folder) && !within(ROOT, stage)
    && !within(stage, folder) && !within(folder, stage), "separate external inputs required");
  const ledger = read(state, pin);
  const allowed = after ? VERIFY : PREFLIGHT;
  requireCheck(Object.hasOwn(allowed, ledger.state) && ledger.reset === allowed[ledger.state],
    "invalid release or reset state");
  requireCheck(ledger.inputs_sha256 === inputsPin, "original preflight input digest");
  const inputs = read(path.join(folder, "inputs.json"), inputsPin);
  const trust = path.join(folder, "receipt.json");
  const receipt = read(trust, inputs.receipt_sha256);
  const release = read(manifest, receipt.manifest_sha256, "integer package size");
  requireCheck(release.version === TAG.slice(1) && release.channel === "release" && release.tag === TAG,
    "first release only");
  requireCheck(equal(release.versions, VERSIONS), "first-release versions");
  const { source_commit: commit, source_tree: tree } = release;
  const group = inputs.group;
  const binding = {
    group, tag: TAG, source_commit: commit, source_tree: tree, manifest_sha256: receipt.manifest_sha256,
  };
  requireCheck(typeof group === "string" && group.trim() && equal(ledger.binding, binding), "release group");
  requireCheck(ledger.remote_tag_target === (after ? commit : null), "remote tag observation");
  const candidate = read(path.join(folder, "candidate.json"), inputs.candidate_manifest_sha256, "candidate package");
  source(queryGit, commit, tree, receipt.baseline_commit, candidate.source_commit, after);
  registration(queryGit, candidate);
  requireCheck(release.packages.every((pkg) => Number.isSafeInteger(pkg.size) && pkg.size > 0), "integer package size");
  const frozen = read(path.join(folder, "frozen.json"), inputs.frozen_sha256);
  const declaration = read(path.join(folder, "declaration.json"), inputs.declaration_sha256);
  requireCheck(frozen.baseline_commit === receipt.baseline_commit
    && frozen.baseline_tree === queryGit("rev-parse", `${receipt.baseline_commit}^{tree}`)
    && declaration.approver === release.approvals.owner, "frozen inputs");
  const reset = read(path.join(folder, "reset.json"), inputs.reset_sha256);
  requireCheck(reset.decision === "approved" && equal(reset.binding, binding)
    && RESET_KEYS.every((key) => equal(reset[key], inputs[key])), "first-release authorization binding");
  approvals(folder, inputs, release, binding);
  const result = await checkPackages(manifest, trust, inputs.receipt_sha256, TAG);
  const names = [path.basename(manifest)];
  for (const { path: name, sha256 } of release.packages) {
    names.push(name, `${name}.sha256`);
    pinned(path.join(stage, `${name}.sha256`), digest(`${sha256}  ${name}\n`));
  }
  requireCheck(sameKeys(fs.readdirSync(stage), names), "unexpected staged files");
  requireCheck(equal(checkVersion("pr", folder, manifest, devBin), receipt.version_check),
    "original PR report differs from fresh checks");
  if (after) {
    requireCheck(releaseBin !== undefined, "release build required");
    checkVersion("tag", folder, manifest, releaseBin);
  }
  return {
    phase, checks_passed: true, release_authorized: false, binding,
    inputs_sha256: inputsPin, state_sha256: pin, packages: result.packages,
  };
}

async function main() {
  let values, phase;
  try {
    const parsed = parseCli(process.argv.slice(2), {
      positionals: 1,
      options: {
        manifest: true, state: true, "state-sha256": true, "inputs-sha256": true,
        "dev-bin-dir": true, "release-bin-dir": false,
      },
    });
    ({ values, positionals: [phase] } = parsed);
    if (values.help) {
      console.log("Usage: node tests/release/first.js release-preflight|release-verify --manifest PATH --state PATH");
      console.log("       --state-sha256 DIGEST --inputs-sha256 DIGEST --dev-bin-dir DIR [--release-bin-dir DIR]");
      return;
    }
    requireCheck(["release-preflight", "release-verify"].includes(phase), "unknown phase");
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
    return;
  }
  try {
    console.log(JSON.stringify(await check(phase, values.manifest, values.state, values["state-sha256"],
      values["inputs-sha256"], values["dev-bin-dir"], values["release-bin-dir"])));
  } catch (error) {
    console.log(JSON.stringify({ phase, checks_passed: false, release_authorized: false, error: error.message }));
    process.exitCode = 1;
  }
}

if (require.main === module) main();

module.exports = { TAG, VERSIONS, check, versionCheck };
