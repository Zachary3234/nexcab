#!/usr/bin/env node
// Fault-matrix tests for the offline, explicit, recoverable upgrade tool.
// Run with:  node --test tests/upgrade/test-upgrade.js
//
// The suite builds a real installed scene (A) from the same prebuilt debug
// binaries, then drives the target package's bin/nexcab update through
// the fault matrix: preflight rejections, consistent-backup and migration
// failures, stop confirmation after a failed cutover, interruption +
// re-entry, and offline restore. A test-only successor package B (built with
// `package.js --upgrade <descriptor>` and a declarative migration plan) exercises the migration/cutover/verification machinery.
//
// Documented gaps (see docs/guides/2026-12-24-升级迁移与恢复指南.md):
//   * The production daemon is FullV1 (user_version must be 1, extra objects
//     rejected), so a successor schema migration cannot complete against it;
//     the successor path therefore tests migration orchestration and
//     failure handling, not a successful cross-version start. There is no real
//     v2-compatible binary in the repo, and the plan forbids treating test B
//     as a release.
//   * Business state (consumed invite, revoked relation, directory watermark,
//     fixed remote TCP port) is seeded in a single-node database and checked
//     through the upgrade target and a real daemon; full two-node
//     protocol state is constructed by the independent QA re-run and later
//     centralized real-host acceptance per the plan.
//   * "Insufficient space" is covered by the injected-number space helper
//     unit test, not by a near-full device.
//   * The systemd stop-confirmation and verification regressions are driven
//     through a PATH-stubbed systemctl with real flock lock holders and real
//     daemons launched by the stub (the --service positive upgrade flow and
//     stop-confirmation/verification-failure paths), not a real systemd user
//     manager. The active-listening fixture owns a real flock lock and
//     loopback listeners. It exercises the packaged --no-service entry. The
//     --service positive flow uses the packaged entry and launches a real
//     daemon through the stub systemctl. Real systemd user-manager
//     behaviour remains later real-host/S5 acceptance scope and is not claimed
//     here. --restore tests only cover the isolated new-root path with
//     stub daemons for stop-confirmation scenarios and a real daemon for the
//     CLI end-to-end path.
//   * Windows real-host behaviour is verified in later real-host acceptance,
//     not here (Linux only).

"use strict";

// Aggregate entry for the upgrade fault-matrix suite. Each domain file
// registers its tests with node:test; the shared scene/package fixtures live
// in ./fixtures/scene.cjs. Run with:
//   node --test tests/upgrade/test-upgrade.js

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const scenarios = [
  ["migration", "test-fixture-shutdown.js"],
  ["recovery", "scenarios/preflight-backup.js"],
  ["migration", "scenarios/migrate-switch.js"],
  ["recovery", "scenarios/recover-rollback.js"],
  ["recovery", "scenarios/restore-new-root.js"],
  ["recovery", "scenarios/lock-service-gateway.js"],
  ["migration", "scenarios/cli-package.js"],
];
const args = process.argv.slice(2);
const [option, group] = args;
assert.ok(
  args.length === 0 || (args.length === 2 && option === "--group" && scenarios.some(([name]) => name === group)),
  "usage: node tests/upgrade/test-upgrade.js [--group migration|recovery]",
);
assert.deepEqual(
  scenarios.map(([, file]) => file).filter(file => file.startsWith("scenarios/")).sort(),
  fs.readdirSync(path.join(__dirname, "scenarios")).map(file => `scenarios/${file}`).sort(),
  "each upgrade scenario file must appear in exactly one test group",
);

require("./fixtures/scene.cjs");
for (const [name, file] of scenarios) {
  if (group === undefined || group === name) require(`./${file}`);
}
