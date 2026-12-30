"use strict";

// Synthetic first-release inputs with real archive validation and no Git writes.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const { TAG, VERSIONS, check, versionCheck } = require("../../scripts/release/first.js");
const { ROOT, PLATFORMS, digest, rehearse } = require("../../scripts/release/rehearse.js");
const { ArchiveFixture, encoded } = require("./fixtures.js");

const COMMIT = "c".repeat(40);
const TREE = "a".repeat(40);
const BASE = "b".repeat(40);
const CANDIDATE = "d".repeat(40);

class FirstFixture extends ArchiveFixture {
  constructor(t) {
    super(t);
    this.dev = path.join(this.root, "dev");
    this.formal = path.join(this.root, "formal");
    this.folder = path.join(this.root, "external");
    fs.mkdirSync(this.folder);
    this.state = path.join(this.folder, "state.json");
    this.root = path.join(this.root, "stage");
    fs.mkdirSync(this.root);
    this.manifest = path.join(this.root, "manifest.json");
    Object.assign(this.release, { channel: "release", versions: structuredClone(VERSIONS), source_commit: COMMIT });
    this.inputs = { group: "fixture" };
    this.candidate = {
      version: "0.1.0-rc.1", channel: "candidate", tag: "v0.1.0-rc.1",
      source_commit: CANDIDATE, source_tree: "f".repeat(40),
      packages: Object.keys(PLATFORMS).map((platform) => ({
        platform, version: "0.1.0-rc.1", arch: "x86_64", size: 1, sha256: digest(platform),
      })),
    };
    for (const entry of this.receipt.version_check.checks) {
      entry.actual ??= "checked";
      if (entry.object === "nexcab-version" || entry.object === "nexcabd-version") {
        entry.actual = entry.object.split("-")[0] + " 0.1.0+dev." + COMMIT.slice(0, 12);
      }
    }
    this.frozen = {
      baseline_commit: BASE, baseline_tree: "e".repeat(40), allowed_files: [], approved_reset: [], samples: {},
    };
    this.declaration = {
      approver: "test-owner", object: "fixture", values: "unchanged",
      migration: "none", rejection: "stop", samples: "tests", compatibility: "same",
    };
    this.report = structuredClone(this.receipt.version_check);
    this.calls = [];
    this.tagError = null;
    this.approvals = Object.fromEntries(Object.entries(this.release.approvals).map(([role, id]) => [
      role, { role, id, actor: role, decision: "approved" },
    ]));
    this.ledger = { state: "none", reset: "reset-available", remote_tag_target: null };
    this.local = null;
    this.dirty = "";
    this.shallow = "false";
    this.services = {
      queryGit: (...args) => this.git(...args),
      checkVersion: (mode) => {
        this.calls.push(mode);
        if (mode === "tag" && this.tagError) throw this.tagError;
        return this.report;
      },
      checkPackages: (...args) => rehearse(...args, this.pins),
    };
  }

  async build() {
    await super.build();
    for (const pkg of this.release.packages) {
      fs.writeFileSync(path.join(this.root, `${pkg.path}.sha256`), `${pkg.sha256}  ${pkg.path}\n`);
    }
    return this;
  }

  git(...args) {
    if (args[0] === "show" && args[1] === `${CANDIDATE}:Cargo.toml`) {
      return '[workspace.package]\nversion="0.1.0-rc.1"';
    }
    if (args[0] === "status") return this.dirty;
    if (args[0] === "merge-base") return "";
    if (args[0] === "show-ref") {
      if (this.local === null) throw Object.assign(new Error("git exited with status 1"), { status: 1 });
      return "";
    }
    const results = {
      "--show-toplevel": ROOT, "--is-shallow-repository": this.shallow,
      [`${CANDIDATE}^{tree}`]: "f".repeat(40), HEAD: COMMIT, "HEAD^{tree}": TREE,
      [`${BASE}^{tree}`]: "e".repeat(40), [`refs/tags/${TAG}^{commit}`]: this.local,
    };
    assert.ok(Object.hasOwn(results, args.at(-1)), args.join(" "));
    return results[args.at(-1)];
  }

  save(name, value) {
    const data = encoded(value);
    fs.writeFileSync(path.join(this.folder, `${name}.json`), data);
    return digest(data);
  }

  prepare(transform = (data) => data) {
    const manifest = transform(encoded(this.release));
    fs.writeFileSync(this.manifest, manifest);
    const inputs = this.inputs;
    this.receipt.manifest_sha256 = digest(manifest);
    inputs.receipt_sha256 = this.save("receipt", this.receipt);
    inputs.candidate_manifest_sha256 = this.save("candidate", this.candidate);
    const binding = {
      group: "fixture", tag: TAG, source_commit: COMMIT, source_tree: TREE,
      manifest_sha256: this.receipt.manifest_sha256,
    };
    inputs.approval_sha256 = Object.fromEntries(Object.entries(this.approvals).map(([role, value]) => [
      role, this.save(role, { binding, ...value }),
    ]));
    inputs.frozen_sha256 = this.save("frozen", this.frozen);
    inputs.declaration_sha256 = this.save("declaration", this.declaration);
    const reset = {
      binding, decision: "approved", frozen_sha256: inputs.frozen_sha256,
      declaration_sha256: inputs.declaration_sha256, candidate_manifest_sha256: inputs.candidate_manifest_sha256,
      approval_sha256: inputs.approval_sha256,
    };
    inputs.reset_sha256 = this.save("reset", reset);
    Object.assign(this.ledger, { binding, inputs_sha256: this.save("inputs", inputs) });
    return this.save("state", this.ledger);
  }

  afterTag() {
    this.local = COMMIT;
    Object.assign(this.ledger, { state: "tag-created", reset: "reset-reserved", remote_tag_target: COMMIT });
  }

  runPhase(phase = "release-preflight", transform) {
    return this.checkPhase(phase, this.prepare(transform), this.ledger.inputs_sha256);
  }

  checkPhase(phase, statePin, inputsPin) {
    return check(phase, this.manifest, this.state, statePin, inputsPin, this.dev, this.formal, this.services);
  }
}

test("first preflight and same-group resume", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const result = await fixture.runPhase();
  assert.equal(result.checks_passed, true);
  assert.equal(result.release_authorized, false);
  Object.assign(fixture.ledger, { state: "preflight-verified", reset: "reset-reserved" });
  assert.equal((await fixture.runPhase()).inputs_sha256, result.inputs_sha256);
});

test("verify is read-only and keeps the original preflight receipt", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const before = await fixture.runPhase();
  fixture.afterTag();
  const pin = fixture.prepare();
  function snapshot() {
    return [fixture.folder, fixture.root].flatMap((folder) => fs.readdirSync(folder).map((name) => (
      [path.join(folder, name), digest(fs.readFileSync(path.join(folder, name)))]
    )));
  }
  const files = snapshot();
  const result = await fixture.checkPhase("release-verify", pin, before.inputs_sha256);
  assert.deepEqual(snapshot(), files);
  assert.equal(result.release_authorized, false);
  assert.equal(result.inputs_sha256, before.inputs_sha256);
  assert.deepEqual(fixture.calls, ["pr", "pr", "tag"]);
  Object.assign(fixture.ledger, { state: "published", reset: "reset-consumed" });
  await assert.rejects(() => fixture.runPhase("release-verify"), /invalid release/);
});

test("require agreement between the phase and reset state", async (t) => {
  const fixture = await new FirstFixture(t).build();
  for (const [state, reset] of [
    ["none", "reset-reserved"], ["preflight-verified", "reset-available"],
    ["tag-created", "reset-reserved"], ["withdrawn", "withdrawn"],
  ]) {
    Object.assign(fixture.ledger, { state, reset });
    await assert.rejects(() => fixture.runPhase(), /invalid release/, state);
  }
  fixture.afterTag();
  fixture.ledger.state = "published";
  await assert.rejects(() => fixture.runPhase("release-verify"), /invalid release/);
});

test("reject labels before preflight and mismatched labels", async (t) => {
  const fixture = await new FirstFixture(t).build();
  fixture.local = COMMIT;
  await assert.rejects(() => fixture.runPhase(), /already exists/);
  fixture.afterTag();
  fixture.local = BASE;
  await assert.rejects(() => fixture.runPhase("release-verify"), /local tag/);
  fixture.ledger.remote_tag_target = null;
  await assert.rejects(() => fixture.runPhase("release-verify"), /remote tag/);
});

test("Git errors do not imply a tag is absent", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const query = fixture.services.queryGit;
  const error = Object.assign(new Error("git exited with status 128"), { status: 128 });
  fixture.services.queryGit = () => { throw error; };
  await assert.rejects(() => fixture.runPhase(), error);
  fixture.services.queryGit = (...args) => {
    if (args[0] === "show-ref") throw error;
    return query(...args);
  };
  await assert.rejects(() => fixture.runPhase(), error);
  fixture.services.queryGit = query;
  fixture.dirty = " M Cargo.lock";
  await assert.rejects(() => fixture.runPhase(), /clean checkout/);
  fixture.dirty = "";
  fixture.shallow = "true";
  await assert.rejects(() => fixture.runPhase(), /clean checkout/);
});

test("authority comes from independent pinned records", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const pin = fixture.prepare();
  for (const name of ["state", "inputs", "candidate", "receipt", "review", "qa", "owner", "reset", "frozen", "declaration"]) {
    fixture.save(name, {});
    await assert.rejects(() => fixture.checkPhase("release-preflight", pin, fixture.ledger.inputs_sha256), /untrusted digest/, name);
    fixture.prepare();
  }
  fixture.approvals.qa.actor = "REVIEW";
  await assert.rejects(() => fixture.runPhase(), /distinct approval/);
  fixture.approvals.review.actor = "Straße";
  fixture.approvals.qa.actor = " STRASSE ";
  await assert.rejects(() => fixture.runPhase(), /distinct approval/);
  Object.assign(fixture.approvals.qa, { actor: "qa", binding: { source_commit: BASE } });
  await assert.rejects(() => fixture.runPhase(), /final approval/);
  const duplicateChannel = (data) => Buffer.from(data.toString().replace(
    '"channel":"release"', '"channel":"release","\\u0063hannel":"release"',
  ));
  await assert.rejects(() => fixture.runPhase("release-preflight", duplicateChannel), /duplicate JSON field/);
});

test("reject stale evidence and development snapshots", async (t) => {
  const fixture = await new FirstFixture(t).build();
  fixture.inputs.group = "elsewhere";
  await assert.rejects(() => fixture.runPhase(), /release group/);
  fixture.inputs.group = "fixture";
  const fractionalVersion = (data) => Buffer.from(data.toString().replace('"user_version":1', '"user_version":1.0'));
  await assert.rejects(() => fixture.runPhase("release-preflight", fractionalVersion), /first-release versions/);
  fixture.release.versions.sqlite.user_version = true;
  await assert.rejects(() => fixture.runPhase(), /first-release versions/);
  fixture.release.versions.sqlite.user_version = 1;
  fixture.release.versions.aliases = 1;
  await assert.rejects(() => fixture.runPhase(), /first-release versions/);
  delete fixture.release.versions.aliases;
  fixture.release.channel = "dev";
  await assert.rejects(() => fixture.runPhase(), /first release only/);
});

test("reject replacing approvals after preflight", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const original = (await fixture.runPhase()).inputs_sha256;
  fixture.afterTag();
  fixture.approvals.owner.actor = "another";
  await assert.rejects(() => fixture.checkPhase("release-verify", fixture.prepare(), original), /original preflight/);
});

test("verify candidate registration", async (t) => {
  const fixture = await new FirstFixture(t).build();
  fixture.candidate.packages.pop();
  await assert.rejects(() => fixture.runPhase(), /candidate platforms/);
  fixture.candidate.source_tree = TREE;
  await assert.rejects(() => fixture.runPhase(), /candidate source/);
  fixture.candidate.channel = "dev";
  await assert.rejects(() => fixture.runPhase(), /candidate identity/);
});

test("reject stale reports", async (t) => {
  const fixture = await new FirstFixture(t).build();
  fixture.report.checks.push({ object: "new", ok: true });
  await assert.rejects(() => fixture.runPhase(), /original PR report/);
  fixture.afterTag();
  fixture.report = fixture.receipt.version_check;
  fixture.tagError = new Error("tag check failed");
  await assert.rejects(() => fixture.runPhase("release-verify"), /tag check failed/);
});

test("reject native executables from staging", async (t) => {
  const fixture = await new FirstFixture(t).build();
  assert.throws(() => versionCheck("tag", fixture.folder, fixture.manifest, fixture.root), /independent native/);
});

test("reject package sizes spelled as floating-point numbers", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const fractionalSize = (data) => {
    const size = `"size":${fixture.release.packages[0].size}`;
    const rewritten = data.toString().replace(size, size + ".0");
    assert.notEqual(rewritten, data.toString());
    assert.deepEqual(JSON.parse(rewritten), JSON.parse(data));
    return Buffer.from(rewritten);
  };
  await assert.rejects(() => fixture.runPhase("release-preflight", fractionalSize), /integer package/);
});

test("reject extra or altered staged files", async (t) => {
  const fixture = await new FirstFixture(t).build();
  const extra = path.join(fixture.root, "extra.zip");
  fs.writeFileSync(extra, "extra");
  await assert.rejects(() => fixture.runPhase(), /unexpected staged/);
  fs.unlinkSync(extra);
  const sidecar = fs.readdirSync(fixture.root).find((name) => name.endsWith(".sha256"));
  fs.writeFileSync(path.join(fixture.root, sidecar), "changed");
  await assert.rejects(() => fixture.runPhase(), /untrusted digest/);
});
