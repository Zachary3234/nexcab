"use strict";
const path = require("node:path");

const H = require("./upgrade.js");
const {
  EXIT_REJECTED,
  EXIT_BLOCKED,
  syncWait,
  ensurePrivateDirectory,
} = require("./upgrade_common.js");

// --- upgrade lock (cross-process exclusion: bash + Node) ----------------------
//
// The lock is an exclusive flock on <prefix>/lib/nexcab-upgrade-state/.upgrade-lock.
// install.sh/uninstall.sh acquire the same lock with `flock -n` on the same
// file; upgrades, recover and isolated new-root restore hold it while
// writing. The lock file is never unlinked: a dead holder's
// kernel flock is released automatically (atomic stale takeover), and a live
// holder keeps it busy (safe rejection), eliminating non-atomic delete races.
function acquireUpgradeLock(ctx) {
  ensurePrivateDirectory(ctx.stateDir);
  const lockPath = path.join(ctx.stateDir, H.UPGRADE_LOCK);
  return H.acquireFlock(lockPath, {
    prefix: true,
    busyExitClass: EXIT_REJECTED,
    busyMessage: `another upgrade, restore or installer operation is in progress for this prefix (lock ${lockPath}); concurrent operations are rejected`,
  });
}

function acquireInstanceLock(ctx) {
  return H.acquireFlock(ctx.lockPath, {
    busyExitClass: EXIT_BLOCKED,
    busyMessage: `the home instance lock (${ctx.lockPath}) is held by another writer; refusing to proceed, no changes were made`,
  });
}

function waitForInstanceLockReleased(lockPath, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const state = H.probeInstanceLock(lockPath);
    if (state === "free") return true;
    // An "unavailable" probe (flock missing) is never a confirmation that the
    // lock was released; fail-closed callers refuse to start the next process.
    if (state === "unavailable") return false;
    syncWait(50);
  }
  return H.probeInstanceLock(lockPath) === "free";
}

module.exports = {
  acquireUpgradeLock,
  releaseUpgradeLock: H.releaseFlock,
  acquireInstanceLock,
  releaseInstanceLock: H.releaseFlock,
  waitForInstanceLockReleased,
};
