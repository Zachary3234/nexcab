"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { assertCleanShutdown, observeShutdown } = require("./fixtures/shutdown.cjs");

function scene(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "nx-shutdown-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const lock = path.join(root, "nexcab.lock");
  const db = path.join(root, "nexcab.sqlite");
  fs.writeFileSync(lock, "");
  fs.writeFileSync(db, "database fixture");
  return { lock, db };
}

function waitExit(child, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    let settled = false;
    let timer = null;
    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      child.off("exit", onExit);
      child.off("error", onError);
    };
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (error) reject(error);
      else resolve(value);
    };
    const onExit = (code, signal) => finish(null, { code, signal });
    const onError = (error) => finish(error);
    child.once("exit", onExit);
    child.once("error", onError);
    timer = setTimeout(() => finish(new Error("child did not exit in time")), timeoutMs);
  });
}

async function waitFile(filePath, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(filePath)) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("fixture file did not appear in time");
}

async function exited(code, stderr = "", options = {}) {
  const script = options.signal
    ? "process.stdout.write(process.argv[3]);"
      + `process.stderr.write(process.argv[1], () => process.kill(process.pid, ${JSON.stringify(options.signal)}));`
    : "process.stdout.write(process.argv[3]); process.stderr.write(process.argv[1]);"
      + "process.exitCode = Number(process.argv[2]);";
  const child = spawn(process.execPath, [
    "-e", script, stderr, String(code), options.stdout || "",
  ], { stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.resume();
  child.fixtureShutdown = observeShutdown(child);
  await waitExit(child, 5000);
  return child;
}

function startHolder(command, args, timeoutMs = 5000) {
  const holder = spawn(command, args, { stdio: ["pipe", "pipe", "ignore"] });
  let stdout = "";
  let settled = false;
  const ready = new Promise((resolve, reject) => {
    let timer = null;
    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      holder.stdout.off("data", onData);
      holder.off("error", onError);
      holder.off("exit", onExit);
      holder.off("close", onClose);
    };
    const finish = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (error) reject(error);
      else resolve();
    };
    const onData = (chunk) => {
      stdout += chunk;
      if (stdout.includes("ready")) finish();
    };
    const onError = (error) => finish(Object.assign(new Error("lock holder failed to start"), { code: error && error.code }));
    const onExit = (code, signal) => finish(new Error(
      `lock holder exited before ready (code=${code}, signal=${signal})`,
    ));
    const onClose = (code, signal) => finish(new Error(
      `lock holder closed before ready (code=${code}, signal=${signal})`,
    ));
    holder.stdout.on("data", onData);
    holder.once("error", onError);
    holder.once("exit", onExit);
    holder.once("close", onClose);
    timer = setTimeout(() => finish(new Error("lock holder did not become ready in time")), timeoutMs);
  });
  return { holder, ready };
}

async function stopHolder(holder) {
  if (!holder || !holder.pid) return;
  if (holder.exitCode !== null || holder.signalCode !== null) return;
  try {
    holder.stdin.end();
  } catch {
    // The holder may already have closed stdin.
  }
  try {
    await waitExit(holder, 5000);
  } catch {
    if (holder.exitCode === null && holder.signalCode === null) {
      try {
        holder.kill("SIGKILL");
      } catch {
        // The holder may have exited between the checks.
      }
    }
    await waitExit(holder, 5000).catch(() => {});
  }
}

test("the fixture admits an exited daemon with a free lock and no companions", async (t) => {
  const { lock, db } = scene(t);
  const child = await exited(0);
  await assertCleanShutdown(child, lock, db);
});

test("the fixture rejects a nonzero exit even if the lock has been released", async (t) => {
  const { lock, db } = scene(t);
  const child = await exited(1,
    "unrelated stderr marker\n"
    + "nexcabd: gateway shutdown budget: failures=cleanup,storage_close cleanup_error=private "
    + "log_sync_incomplete=true admin_released_at_t0=13ms released_at_t0=180ms\n",
    { stdout: "unrelated stdout marker\n" });
  await assert.rejects(assertCleanShutdown(child, lock, db), ({ message }) => {
    assert.match(message, /"exitCode":1,"signalCode":null,"lock":"free"/);
    assert.match(message, /"failures":\["cleanup","storage_close"\]/);
    assert.match(message, /"logSyncIncomplete":true/);
    assert.match(message, /"releaseTime":"180ms"/);
    assert.doesNotMatch(message, /unrelated stderr marker|unrelated stdout marker|private/);
    return true;
  });
});

test("the fixture rejects a lock that remains held after successful exit", async (t) => {
  const { lock, db } = scene(t);
  const child = await exited(0);
  const { holder, ready } = startHolder("flock", ["--no-fork", lock, process.execPath, "-e",
    "process.stdin.resume(); process.stdout.write('ready');",
  ]);
  try {
    await ready;
    await assert.rejects(assertCleanShutdown(child, lock, db), /"exitCode":0,"signalCode":null,"lock":"held"/);
  } finally {
    await stopHolder(holder);
  }
});

test("the fixture reports and preserves a WAL left after successful exit", async (t) => {
  const { lock, db } = scene(t);
  const wal = db + "-wal";
  fs.writeFileSync(wal, "wal fixture");
  const child = await exited(0);
  await assert.rejects(
    assertCleanShutdown(child, lock, db),
    /"companions":\[\{"suffix":"-wal","type":"file","size":11\}\]/,
  );
  assert.equal(fs.readFileSync(wal, "utf8"), "wal fixture");
  assert.equal(fs.readFileSync(db, "utf8"), "database fixture");
});

test("the fixture reports a signal exit with bounded shutdown fields", async (t) => {
  const { lock, db } = scene(t);
  const child = await exited(0,
    "nexcabd: shutdown timing: gateway_observed_at_t0=Some(1ms) tasks_collected_at_t0=Some(2ms) "
    + "join_returned_at_t0=3ms admin_released_at_t0=4ms released_at_t0=9ms\n",
    { signal: "SIGTERM" });
  await assert.rejects(assertCleanShutdown(child, lock, db), ({ message }) => {
    assert.match(message, /"exitCode":null,"signalCode":"SIGTERM","lock":"free"/);
    assert.match(message, /"releaseTime":"9ms"/);
    return true;
  });
});

test("the lock holder wait fails promptly on spawn failure", async () => {
  const missing = path.join(os.tmpdir(), `nx-shutdown-missing-${process.pid}-${Date.now()}`);
  const { holder, ready } = startHolder(missing, []);
  await assert.rejects(ready, { code: "ENOENT" });
  await stopHolder(holder);
  assert.equal(holder.pid, undefined);
});

test("the lock holder wait fails promptly on an early exit", async () => {
  const { holder, ready } = startHolder(process.execPath, [
    "-e", "process.stdout.write('starting'); process.exit(3);",
  ]);
  await assert.rejects(ready, /lock holder exited before ready/);
  await stopHolder(holder);
});

test("the fixture bounds shutdown observation when a descendant holds stderr", async (t) => {
  const { lock, db } = scene(t);
  const dir = path.dirname(lock);
  const exitedFile = path.join(dir, "descendant.exited");
  const descendantCode = "const fs = require('node:fs');"
    + "process.on('exit', () => fs.writeFileSync(process.argv[1], 'exited'));"
    + "setTimeout(() => process.exit(0), 300);";
  const child = spawn(process.execPath, [
    "-e",
    "const { spawn } = require('node:child_process');"
    + "const fs = require('node:fs');"
    + "const [exited] = process.argv.slice(1);"
    + `const descendant = spawn(process.execPath, ['-e', ${JSON.stringify(descendantCode)}, exited], `
    + "{ stdio: ['ignore', 'ignore', 2] });"
    + "descendant.unref();"
    + "process.stderr.write('nexcabd: shutdown timing: gateway_observed_at_t0=Some(1ms) "
    + "tasks_collected_at_t0=Some(2ms) join_returned_at_t0=3ms admin_released_at_t0=4ms "
    + "released_at_t0=7ms\\n');"
    + "process.exitCode = 1;",
    exitedFile,
  ], { stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.resume();
  child.fixtureShutdown = observeShutdown(child, 200);
  const started = Date.now();
  try {
    await waitExit(child, 5000);
    await assert.rejects(assertCleanShutdown(child, lock, db), ({ message }) => {
      assert.match(message, /"exitCode":1,"signalCode":null,"lock":"free"/);
      assert.match(message, /"releaseTime":"7ms"/);
      assert.match(message, /"stderrTimedOut":true/);
      return true;
    });
    assert.equal(child.stderr.destroyed, true, "timed-out stderr read side is closed");
    assert.ok(Date.now() - started < 2000, "shutdown observation must settle within its bound");
    await waitFile(exitedFile, 3000);
  } finally {
    fs.rmSync(exitedFile, { force: true });
  }
});
