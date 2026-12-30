"use strict";

// Synthetic records for the protected workflow. No Git, valid archive or external authority.
const { createHash } = require("node:crypto");

function sha(data) {
  return createHash("sha256").update(data).digest("hex");
}

function encodeRecord(value, indent) {
  return JSON.stringify(value, null, indent) + (indent ? "\n" : "");
}

function fixture(phase, editManifest = () => {}, encode = encodeRecord) {
  const assets = new Map();
  const release = {
    channel: "release", version: "0.1.0", tag: "v0.1.0", source_commit: "c".repeat(40), source_tree: "d".repeat(40),
    lock_sha256: sha("synthetic Cargo.lock"), approvals: { review: "review-1", qa: "qa-2", owner: "owner-3" },
    versions: {
      node: "1.0", enrollment: "1.0", admin: "1.0",
      capabilities: { tcp: 1, "tcp.complete": 1, websocket: 1 },
      sqlite: { application_id: "0x4E584342", user_version: 1 },
    },
    packages: [],
  };
  const summary = {
    channel: "release", version: "0.1.0", source_commit: release.source_commit, source_tree: release.source_tree,
    dirty: false, inputs_sha256: sha("synthetic source"), lock_sha256: release.lock_sha256,
    release_authorized: false, packages: [],
  };
  const packages = [];
  const platforms = [
    ["linux", "tar.gz", "x86_64-unknown-linux-musl", "1.100.1", 10],
    ["windows", "zip", "x86_64-pc-windows-msvc", "1.100.0", 11],
  ];
  let sums = "";
  for (const [platform, extension, target, rust, files] of platforms) {
    const name = `nexcab-0.1.0-${platform}-x86_64.${extension}`;
    const archive = Buffer.from(`synthetic binary for ${platform}\x00\xff`, "latin1");
    const sha256 = sha(archive);
    const side = Buffer.from(`${sha256}  ${name}\n`);
    sums += side;
    assets.set(name, archive);
    assets.set(`${name}.sha256`, side);
    const common = { platform, arch: "x86_64", version: "0.1.0", path: name };
    const toolchain = { rustc: `rustc ${rust} (fixture)`, cargo: `cargo ${rust} (fixture)` };
    const versions = { nexcab: "nexcab 0.1.0", nexcabd: "nexcabd 0.1.0" };
    release.packages.push({ ...common, size: archive.length, sha256 });
    packages.push({ platform, sha256, versions, toolchain, files });
    summary.packages.push({
      ...common, bytes: archive.length, sha256,
      sidecar: { path: `${name}.sha256`, bytes: side.length, sha256: sha(side) },
      target, toolchain, build_args: `cargo build --locked --bins --target ${target} --release --offline --message-format=json-render-diagnostics`,
      cross: false, native_versions: versions, version_read_back: true,
      rebuild: { bytes: archive.length, sha256, identical: true },
    });
  }
  assets.set("SHA256SUMS", Buffer.from(sums));
  assets.set("summary.json", Buffer.from(JSON.stringify(summary, null, 2) + "\n"));

  editManifest(release);
  const manifest = encode(release, 2);
  const manifest_sha256 = sha(manifest);
  const group = "synthetic-group";
  const binding = { group, tag: release.tag, source_commit: release.source_commit, source_tree: release.source_tree, manifest_sha256 };
  const controls = {
    phase, repository: "owner/name", repository_id: "123", run_id: "456", manifest_sha256, control_commit: "a".repeat(40),
  };
  const request = { ...controls, now: Date.now() };
  const packet = {
    ...controls, authorization: "approved", expires_at: new Date(request.now + 3600000).toISOString(),
    run_attempt: "1", artifact_id: "789", artifact_digest: "sha256:" + sha("synthetic artifact"),
    summary_sha256: sha(assets.get("summary.json")), tag_ruleset_ids: ["11", "12"],
    tag_rule_audit: [
      { id: "11", updated_at: "2026-12-20T00:00:00Z",
        bypass_actors: [{ actor_type: "Integration", actor_id: 42, bypass_mode: "always" }] },
      { id: "12", updated_at: "2026-12-20T00:00:00Z", bypass_actors: [] },
    ],
    public_visibility_approved: phase === "activate", draft_release_id: phase === "activate" ? "999" : null,
    controlled_artifacts_cleared: phase === "activate", manifest,
  };
  const approval_sha256 = {};
  for (const [role, id] of Object.entries(release.approvals)) {
    packet[role] = encode({ role, id, actor: `fixture-${role}`, decision: "approved", binding });
    approval_sha256[role] = sha(packet[role]);
  }
  const pins = {
    candidate_manifest_sha256: sha("candidate"), frozen_sha256: sha("frozen"), declaration_sha256: sha("declaration"),
    approval_sha256,
  };
  packet.reset = encode({ decision: "approved", binding, ...pins });
  packet.inputs = encode({ group, ...pins, receipt_sha256: sha("receipt"), reset_sha256: sha(packet.reset) });
  const base = { binding, inputs_sha256: sha(packet.inputs) };
  const report = { ...base, checks_passed: true, release_authorized: false, packages };
  packet.preflight_state = encode({ ...base, state: "none", reset: "reset-available", remote_tag_target: null });
  packet.preflight = { ...report, phase: "release-preflight", state_sha256: sha(packet.preflight_state) };
  const after = { ...base, reset: "reset-reserved", remote_tag_target: release.source_commit };
  packet.verification_state = phase === "tag" ? null : encode({ ...after, state: "tag-created" });
  packet.verification = phase === "tag" ? null : structuredClone({
    ...report, phase: "release-verify", state_sha256: sha(packet.verification_state),
  });
  packet.ledger = encode({
    tag: { ...base, state: "preflight-verified", reset: "reset-reserved", remote_tag_target: null },
    stage: { ...after, state: "verified" },
    activate: { ...after, state: "published", reset: "reset-consumed" },
  }[phase]);
  return { packet, request, assets, binding };
}

module.exports = { fixture, sha };
