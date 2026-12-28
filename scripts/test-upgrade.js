#!/usr/bin/env node
// Fault-matrix tests for the offline, explicit, recoverable upgrade tool.
// Run with:  node --test scripts/test-upgrade.js
//
// The suite builds a real installed scene (A) from the same prebuilt debug
// binaries, then drives the in-package upgrade entry (B's upgrade.sh) through
// the fault matrix: preflight rejections, consistent-backup and migration
// failures, stop confirmation after a failed cutover, interruption +
// re-entry, and offline restore. A test-only successor package B (built with
// `package.js --upgrade <descriptor>` and the python migration driver in
// tests/upgrade-fixture/) exercises the migration/cutover/verification machinery.
//
// Documented gaps (see docs/deployment/2026-12-24-升级迁移与恢复指南.md):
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
//     manager. The active-listening fixture still holds the lock and ports from
//     Python and the packaged upgrade entry runs with --no-service there; the
//     --service positive flow is exercised through the packaged entry with the
//     stub systemctl launching a real daemon. Real systemd user-manager
//     behaviour remains later real-host/S5 acceptance scope and is not claimed
//     here. --restore-backup tests only cover the isolated new-root path with
//     stub daemons for stop-confirmation scenarios and a real daemon for the
//     CLI end-to-end path.
//   * Windows real-host behaviour is verified in later real-host acceptance,
//     not here (Linux only).

"use strict";

// Aggregate entry for the upgrade fault-matrix suite. Each domain file
// registers its tests with node:test; the shared scene/package fixtures live
// in ./upgrade-test-fixture.js. Run with:
//   node --test scripts/test-upgrade.js

require("./upgrade-test-fixture.js");
require("./upgrade-tests/preflight-backup.js");
require("./upgrade-tests/migrate-switch.js");
require("./upgrade-tests/recover-rollback.js");
require("./upgrade-tests/restore-new-root.js");
require("./upgrade-tests/lock-service-gateway.js");
require("./upgrade-tests/cli-package.js");
