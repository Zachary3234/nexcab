"use strict";

const fs = require("node:fs");
const { ENGINE } = require("./native.cjs");

const FAILURE_NAMES = new Set([
  "none", "admin", "listener", "panic", "thread_exit", "control_lost", "startup",
  "drain_timeout", "tasks_aborted", "task_collect_timeout", "thread_target",
  "total_budget", "task_panic", "tasks_remain", "log_flush", "cleanup",
  "task_unexpected_cancel", "health_probe", "threads_unjoined", "storage_close", "node",
]);
const MAX_SUMMARY_LINE = 4096;
const OBSERVE_TIMEOUT_MS = 2000;

function recordShutdownLine(line, summary) {
  if (line.length > MAX_SUMMARY_LINE || !/^nexcabd: (?:gateway shutdown budget|shutdown timing): /.test(line)) return;
  const failures = line.match(/ failures=([a-z_,]+)(?= |$)/)?.[1].split(",");
  if (failures && failures.every((failure) => FAILURE_NAMES.has(failure))) summary.failures = failures;
  const incomplete = line.match(/ log_sync_incomplete=(true|false) admin_released_at_t0=/)?.[1];
  if (incomplete) summary.logSyncIncomplete = incomplete === "true";
  const duration = line.match(/ released_at_t0=(\d{1,10}(?:\.\d{1,9})?(?:ns|µs|ms|s))(?= |$)/)?.[1];
  if (duration) summary.releaseTime = duration;
}

// Retain only known shutdown fields. Observation settles when the child exits
// and stderr closes, with a bounded fallback for inherited pipe holders.
function observeShutdown(child, timeoutMs = OBSERVE_TIMEOUT_MS) {
  const summary = {};
  const stderr = child && child.stderr;
  if (!stderr) return Promise.resolve(summary);
  return new Promise((resolve) => {
    let pending = "";
    let discardPartial = false;
    let exited = child.exitCode !== null || child.signalCode !== null;
    let streamDone = Boolean(stderr.readableEnded || stderr.destroyed);
    let settled = false;
    let timer = null;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      stderr.off("data", onData);
      stderr.off("end", onStreamDone);
      stderr.off("close", onStreamDone);
      stderr.off("error", onStreamDone);
      child.off("exit", onExit);
      child.off("close", onChildClose);
      child.off("error", onChildError);
    };
    const finish = (timedOut) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (timedOut) {
        summary.stderrTimedOut = true;
        if (!stderr.destroyed) {
          try {
            stderr.destroy();
          } catch {
            // The read side may already be closed.
          }
        }
      }
      resolve(summary);
    };
    const onData = (chunk) => {
      const lines = (pending + chunk).split("\n");
      const partial = lines.pop();
      if (discardPartial && lines.length > 0) lines.shift();
      discardPartial = (discardPartial && !chunk.includes("\n")) || partial.length > MAX_SUMMARY_LINE;
      pending = discardPartial ? "" : partial;
      for (const line of lines) recordShutdownLine(line, summary);
    };
    const onStreamDone = () => {
      streamDone = true;
      if (exited) finish(false);
    };
    const onExit = () => {
      exited = true;
      if (streamDone) {
        finish(false);
      } else if (timer === null) {
        timer = setTimeout(() => finish(true), timeoutMs);
      }
    };
    const onChildClose = () => {
      exited = true;
      streamDone = true;
      finish(false);
    };
    const onChildError = () => {
      summary.spawnError = true;
      exited = true;
      streamDone = true;
      finish(false);
    };

    stderr.setEncoding("utf8");
    stderr.on("data", onData);
    stderr.once("end", onStreamDone);
    stderr.once("close", onStreamDone);
    stderr.once("error", onStreamDone);
    child.once("exit", onExit);
    child.once("close", onChildClose);
    child.once("error", onChildError);
    if (exited) {
      if (streamDone) finish(false);
      else timer = setTimeout(() => finish(true), timeoutMs);
    }
  });
}

function companionEvidence(dbPath) {
  const companions = [];
  for (const suffix of ["-journal", "-wal", "-shm"]) {
    try {
      const metadata = fs.lstatSync(dbPath + suffix, { throwIfNoEntry: false });
      if (!metadata) continue;
      const type = metadata.isFile() ? "file"
        : metadata.isSymbolicLink() ? "symlink"
          : metadata.isDirectory() ? "directory"
            : "other";
      companions.push({ suffix, type, size: metadata.size });
    } catch {
      companions.push({ suffix, type: "unavailable", size: null });
    }
  }
  return companions;
}

async function assertCleanShutdown(child, lockPath, dbPath) {
  const { exitCode, signalCode } = child;
  let lock = "unavailable";
  try {
    lock = ENGINE.probeInstanceLock(lockPath);
  } catch {
    // Preserve the process and companion evidence even if the probe cannot open the lock.
  }
  const companions = companionEvidence(dbPath);
  if (exitCode === 0 && signalCode === null && lock === "free" && companions.length === 0) return;
  const exited = exitCode !== null || signalCode !== null;
  let shutdown;
  if (exited) {
    try {
      if (child.fixtureShutdown && typeof child.fixtureShutdown.then === "function") {
        shutdown = await child.fixtureShutdown;
      } else if (child.stderr) {
        shutdown = await observeShutdown(child);
      }
    } catch {
      shutdown = { observationFailed: true };
    }
  }
  throw new Error("fixture daemon did not stop cleanly: " + JSON.stringify({
    exitCode, signalCode, lock, companions, shutdown,
  }));
}

module.exports = { assertCleanShutdown, observeShutdown };
