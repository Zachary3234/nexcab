"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { verifyPacket, verifyCustody } = require("../../scripts/release/custody.js");
const { fixture, sha } = require("./custody-fixture.js");

const failure = { message: "Release custody verification failed" };

function stage(t, phase = "stage", editManifest, encode) {
  const data = fixture(phase, editManifest, encode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "custody-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, content] of data.assets) fs.writeFileSync(path.join(dir, name), content);
  function verify(packet = data.packet, raw = JSON.stringify(packet), pin = sha(raw)) {
    return verifyCustody(raw, pin, data.request, dir);
  }
  return { ...data, dir, verify };
}

function amend(raw, change) {
  const value = JSON.parse(raw);
  change(value);
  return JSON.stringify(value);
}

test("all three authorizations preserve the six original files and binding", (t) => {
  for (const phase of ["tag", "stage", "activate"]) {
    const { packet, verify, dir, assets, binding } = stage(t, phase);
    const { lock_sha256 } = JSON.parse(assets.get("summary.json"));
    const expected = { packet, assets, binding, lock_sha256 };
    assert.deepEqual(verify(), expected);
    const checked = verify(packet, JSON.stringify(packet, null, 2) + "\n");
    assert.deepEqual(checked, expected);
    assert.deepEqual(fs.readdirSync(dir).sort(), [...assets.keys()].sort());
    for (const [name, data] of assets) {
      const file = path.join(dir, name);
      assert.deepEqual(fs.readFileSync(file), data);
      fs.writeFileSync(file, "changed after inspection");
      assert.deepEqual(checked.assets.get(name), data);
    }
  }
});

test("embedded evidence preserves original whitespace through all raw hashes", (t) => {
  const encode = (value) => " \t\r\n" + JSON.stringify(value, null, "\t").replaceAll("\n", "\r\n") + "\r\n\t";
  const { packet, request, binding, verify } = stage(t, "activate", undefined, encode);
  const raw = JSON.stringify(packet);
  assert.deepEqual(verifyPacket(raw, sha(raw), request), { packet, binding });
  assert.deepEqual(verify().packet, packet);
  assert.throws(() => verify({ ...packet, owner: packet.owner.replaceAll("\r\n", "\n") }), failure);
});

test("packet verification binds authorization before files and their reports are available", (t) => {
  const { packet, request, binding, verify } = stage(t, "activate");
  const pending = { ...packet, preflight: null, verification: null, summary_sha256: sha("unfetched summary") };
  const raw = JSON.stringify(pending);
  assert.deepEqual(verifyPacket(raw, sha(raw), request), { packet: pending, binding });
  assert.throws(() => verify(pending), failure);
  assert.throws(() => verifyPacket(raw, sha(raw + "\n"), request), failure);
  assert.throws(() => verifyPacket(raw, sha(raw), { ...request, run_id: "999" }), failure);
  const malformed = JSON.stringify({ ...pending, inputs: '{"sensitive-placeholder":' });
  assert.throws(() => verifyPacket(malformed, sha(malformed), request), failure);
});

test("pin, raw JSON representation and each selection field are authoritative", (t) => {
  const { packet, verify, request } = stage(t);
  const raw = JSON.stringify(packet);
  assert.throws(() => verify(packet, raw, sha(raw + "\n")), failure);
  for (const invalid of [
    '{"sensitive-placeholder":', raw + "\n\n", raw.replace("{", '{"authorization":"denied",'),
    raw.replace("{", '{"\\u0070hase":"tag",'), raw.replace("synthetic-group", "临".repeat(17000)),
  ]) assert.throws(() => verify(packet, invalid), failure);
  for (const field of Object.keys(request).filter((key) => key !== "now")) {
    assert.throws(() => verify({ ...packet, [field]: "different" }), failure, field);
  }
  for (const [field, values] of Object.entries({
    authorization: ["not-approved"], expires_at: [new Date(request.now).toISOString(), "2099-02-30T00:00:00Z"],
    public_visibility_approved: [true], controlled_artifacts_cleared: [true, null, undefined],
    artifact_digest: [sha("missing prefix")], run_attempt: [1, "01"],
    artifact_id: ["0", 123], tag_ruleset_ids: [[], ["1", "1"], ["2", 3]], tag_ruleset_id: ["11"],
    draft_release_id: [0, "1"], manifest: [packet.manifest + "\n"], summary_sha256: [sha("other")],
  })) {
    for (const value of values) assert.throws(() => verify({ ...packet, [field]: value }), failure, field);
  }
});

test("ruleset audit covers exactly the selected IDs and at most one Integration exception", (t) => {
  const { packet, verify } = stage(t);
  const [creation, immutable] = packet.tag_rule_audit;
  const [actor] = creation.bypass_actors;
  assert.doesNotThrow(() => verify({ ...packet, tag_rule_audit: [immutable, creation] }));
  assert.doesNotThrow(() => verify({ ...packet, tag_rule_audit: [{ ...creation, bypass_actors: [] }, immutable] }));
  for (const invalid of [
    undefined, [], [creation], [creation, immutable, { ...immutable, id: "13" }],
    [creation, creation], [creation, { ...immutable, id: "13" }],
    [creation, { ...immutable, id: 12 }], [creation, { ...immutable, extra: true }],
    [creation, { ...immutable, updated_at: "2026-12-20T00:00:00+00:00" }],
    [creation, { ...immutable, updated_at: "2026-02-30T00:00:00Z" }],
    [creation, { ...immutable, updated_at: undefined }],
    [creation, { ...immutable, bypass_actors: undefined }],
    [creation, { ...immutable, bypass_actors: [{ ...actor, actor_id: 43 }] }],
    [{ ...creation, bypass_actors: [actor, actor] }, immutable],
    ...[
      { actor_type: "Team" }, { actor_id: 0 }, { actor_id: Number.MAX_SAFE_INTEGER + 1 },
      { actor_id: "42" }, { bypass_mode: "pull_request" }, { extra: true },
    ].map((delta) => [{ ...creation, bypass_actors: [{ ...actor, ...delta }] }, immutable]),
  ]) assert.throws(() => verify({ ...packet, tag_rule_audit: invalid }), failure);
});

test("approval and reset bindings survive an independent recheck of all input pins", (t) => {
  const { packet, verify } = stage(t);
  // Recompute the synthetic chain so a rejection cannot rely on a stale outer pin.
  for (const [field, change] of [
    ["review", (v) => { v.role = "qa"; }],
    ["qa", (v) => { v.actor = "  FIXTURE-OWNER "; }],
    ["owner", (v) => { v.id = "other"; }],
    ["qa", (v) => { v.decision = "rejected"; }],
    ["review", (v) => { v.binding.source_tree = "f".repeat(40); }],
    ["reset", (v) => { v.candidate_manifest_sha256 = sha("another candidate"); }],
    ["reset", (v) => { v.binding.group = "other"; }],
    ["inputs", (v) => { delete v.receipt_sha256; }],
  ]) {
    const copy = structuredClone(packet);
    copy[field] = amend(copy[field], change);
    copy.inputs = amend(copy.inputs, (inputs) => {
      if (["review", "qa", "owner"].includes(field)) {
        inputs.approval_sha256[field] = sha(copy[field]);
        copy.reset = amend(copy.reset, (v) => { v.approval_sha256 = inputs.approval_sha256; });
      }
      inputs.reset_sha256 = sha(copy.reset);
    });
    const digest = sha(copy.inputs);
    for (const key of ["ledger", "verification_state", "preflight_state"]) {
      copy[key] = amend(copy[key], (v) => { v.inputs_sha256 = digest; });
    }
    for (const key of ["verification", "preflight"]) {
      copy[key].inputs_sha256 = digest;
      copy[key].state_sha256 = sha(copy[key + "_state"]);
    }
    assert.throws(() => verify(copy), failure, field);
  }
});

test("preflight and post-tag reports match the exact ledger exports and native package checks", (t) => {
  const { packet, verify } = stage(t);
  for (const phase of ["preflight", "verification"]) {
    const report = packet[phase];
    for (const delta of [
      { checks_passed: false }, { release_authorized: true }, { state_sha256: sha("another export") },
      { phase: "release" }, { inputs_sha256: sha("other inputs") }, { packages: report.packages.slice(1) },
      { binding: { ...report.binding, group: "another" } },
    ]) assert.throws(() => verify({ ...packet, [phase]: { ...report, ...delta } }), failure);
    const key = phase + "_state";
    const state = amend(packet[key], (v) => { v.remote_tag_target = "f".repeat(40); });
    assert.throws(() => verify({ ...packet, [key]: state, [phase]: { ...report, state_sha256: sha(state) } }), failure);
  }
  const same = structuredClone(packet);
  for (const report of [same.preflight, same.verification]) report.packages[0].toolchain.cargo = "cargo 1.100.1 (other)";
  assert.throws(() => verify(same), failure);
  for (const key of ["reset", "review", "qa", "owner", "inputs", "verification_state", "preflight_state"]) {
    assert.throws(() => verify({ ...packet, [key]: packet[key] + "\n" }), failure, key);
  }
});

test("only the reserved group can resume preflight or an existing draft before publication", (t) => {
  const tag = stage(t, "tag");
  tag.packet.preflight_state = tag.packet.ledger;
  tag.packet.preflight.state_sha256 = sha(tag.packet.ledger);
  assert.doesNotThrow(() => tag.verify());
  assert.throws(() => tag.verify({ ...tag.packet, draft_release_id: "1" }), failure);
  assert.throws(() => tag.verify({ ...tag.packet, controlled_artifacts_cleared: true }), failure);
  const { packet, verify } = stage(t);
  for (const state of ["uploading", "partial", "tag-created", "withdrawn", "published"]) {
    const ledger = amend(packet.ledger, (value) => { value.state = state; });
    assert.throws(() => verify({ ...packet, ledger }), failure);
    const resume = () => verify({ ...packet, ledger, draft_release_id: "123" });
    if (["uploading", "partial"].includes(state)) assert.doesNotThrow(resume);
    else assert.throws(resume, failure);
  }
  const active = stage(t, "activate");
  for (const delta of [
    { draft_release_id: null }, { public_visibility_approved: false }, { verification: null },
    { controlled_artifacts_cleared: false }, { controlled_artifacts_cleared: "true" },
    { controlled_artifacts_cleared: undefined },
    { ledger: packet.ledger }, { ledger: amend(active.packet.ledger, (v) => { v.reset = "reset-reserved"; }) },
  ]) assert.throws(() => active.verify({ ...active.packet, ...delta }), failure);
});

test("reject changes to any file, extra entries and non-regular or linked inputs", (t) => {
  const { dir, assets, verify } = stage(t);
  for (const [name, data] of assets) {
    const file = path.join(dir, name);
    fs.writeFileSync(file, Buffer.alloc(data.length));
    assert.throws(() => verify(), failure, name);
    fs.writeFileSync(file, data);
  }
  const hidden = path.join(dir, ".unexpected");
  fs.writeFileSync(hidden, "sensitive-placeholder");
  assert.throws(() => verify(), failure);
  const sums = path.join(dir, "SHA256SUMS");
  fs.unlinkSync(hidden);
  const outside = dir + "-outside";
  t.after(() => fs.rmSync(outside, { force: true }));
  fs.renameSync(sums, outside);
  assert.throws(() => verify(), failure);
  fs.linkSync(outside, sums);
  assert.throws(() => verify(), failure);
  fs.unlinkSync(sums);
  if (process.platform !== "win32") {
    fs.symlinkSync(outside, sums);
    assert.throws(() => verify(), failure);
    fs.unlinkSync(sums);
  }
  fs.mkdirSync(sums);
  assert.throws(() => verify(), failure);
});

test("even a repinned summary must match the exact clean native release and rebuild", (t) => {
  const { packet, dir, verify, assets } = stage(t);
  for (const change of [
    (s) => { s.source_tree = "e".repeat(40); }, (s) => { s.lock_sha256 = sha("different lock"); },
    (s) => { s.dirty = true; }, (s) => { s.release_authorized = true; }, (s) => { s.extra = "private"; },
    (s) => { s.packages[0].rebuild.identical = false; }, (s) => { s.packages[0].sidecar.bytes++; },
    (s) => { s.packages[1].version_read_back = false; }, (s) => { s.packages[1].cross = true; },
    (s) => { s.packages[0].build_args = "cargo build"; }, (s) => { s.packages[1].target = "other"; },
  ]) {
    const summary = JSON.parse(assets.get("summary.json"));
    change(summary);
    const raw = JSON.stringify(summary, null, 2) + "\n";
    fs.writeFileSync(path.join(dir, "summary.json"), raw);
    assert.throws(() => verify({ ...packet, summary_sha256: sha(raw) }), failure);
  }
});

test("manifest may omit the Cargo.lock digest carried by the checked summary", (t) => {
  const { packet, dir, assets, verify } = stage(t, "stage", (release) => { delete release.lock_sha256; });
  assert.equal(verify().lock_sha256, JSON.parse(assets.get("summary.json")).lock_sha256);
  for (const lock of [undefined, null, "f".repeat(63)]) {
    const summary = { ...JSON.parse(assets.get("summary.json")), lock_sha256: lock };
    const raw = JSON.stringify(summary, null, 2) + "\n";
    fs.writeFileSync(path.join(dir, "summary.json"), raw);
    assert.throws(() => verify({ ...packet, summary_sha256: sha(raw) }), failure);
  }
});

test("fully rebound evidence cannot change the first-release contract or file identities", (t) => {
  for (const change of [
    (r) => { r.versions.sqlite.user_version = 2; },
    (r) => { r.versions.capabilities["tcp.complete"] = false; },
    (r) => { r.version = "0.1.0-rc.1"; },
    (r) => { r.channel = "dev"; },
    (r) => { r.tag = "v0.1.1"; },
    (r) => { r.approvals.owner = r.approvals.qa; },
    (r) => { r.source_commit = "c".repeat(12); },
    (r) => { r.source_tree = "e".repeat(40); },
    (r) => { r.lock_sha256 = sha("unrelated"); },
    (r) => { r.lock_sha256 = null; },
    (r) => { r.packages[0].path = "../archive"; },
    (r) => { r.packages[0].size--; },
    (r) => { r.packages[1].sha256 = sha("other binary"); },
    (r) => { r.packages[1] = r.packages[0]; },
  ]) assert.throws(stage(t, "stage", change).verify, failure);
});

test("offline entry checks the independent selection without exposing the packet or granting approval", (t) => {
  const { spawnSync } = require("node:child_process");
  const tool = path.resolve(__dirname, "../../scripts/release/custody.js");
  for (const phase of ["tag", "stage", "activate"]) {
    const { packet, request, dir } = stage(t, phase);
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "external-"));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = path.join(root, "request.json");
    const raw = JSON.stringify(packet, null, 2) + "\n";
    fs.writeFileSync(file, raw);
    const args = [
      "--packet", file, "--packet-sha256", sha(raw), "--bundle", dir,
      "--phase", phase, "--repository", request.repository, "--repository-id", request.repository_id,
      "--run-id", request.run_id, "--manifest-sha256", request.manifest_sha256,
      "--control-commit", request.control_commit,
    ];
    const run = (input) => spawnSync(process.execPath, [tool, ...input], { encoding: "utf8", cwd: root });
    const result = run(args);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), {
      phase, checks_passed: true, release_authorized: false, remote_checked: false,
    });
    assert.equal(result.stderr, "");
    for (const wrong of [
      args.map((value) => value === request.repository_id ? "222" : value),
      args.map((value) => value === sha(raw) ? sha(raw.trim()) : value),
      [...args, "--phase", phase], args.slice(2),
    ]) {
      const denied = run(wrong);
      assert.equal(denied.status, 1);
      assert.equal(denied.stdout, "");
      assert.match(denied.stderr, /^Offline custody check failed\./);
      assert.ok(!denied.stderr.includes(file));
      assert.ok(!denied.stderr.includes("fixture-owner"));
    }
    assert.equal(fs.readFileSync(file, "utf8"), raw);
    assert.deepEqual(fs.readdirSync(root), ["request.json"]);
  }
});
