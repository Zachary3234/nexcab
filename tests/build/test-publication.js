"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { Worker } = require("node:worker_threads");
const { digest } = require("../../scripts/release/rehearse.js");
const { ArchiveFixture } = require("../release/fixtures.js");

const packageModule = require.resolve("../../scripts/build/package.js");
const { publish, inputDigest } = require(packageModule);
const dev = { platform: "linux", arch: "x86_64", channel: "dev" };

async function archiveFixture(t, { channel = "dev", readme } = {}) {
  const fixture = new ArchiveFixture(t);
  fixture.release.channel = channel;
  if (channel === "release") fixture.release.source_commit = "a".repeat(40);
  await fixture.package(dev.platform, { readme });
  const name = fixture.release.packages[0].path;
  const input = path.join(fixture.root, name);
  const out = path.join(fixture.root, "output");
  fs.mkdirSync(out);
  return { input, output: path.join(out, name), name, out, bytes: fs.readFileSync(input) };
}

function receipt(output, bytes) {
  return Buffer.from(`${digest(bytes)}  ${path.basename(output)}\n`);
}

function assertOutput(output, bytes) {
  assert.deepEqual(fs.readFileSync(output), bytes);
  assert.deepEqual(fs.readFileSync(output + ".sha256"), receipt(output, bytes));
  const name = path.basename(output);
  assert.deepEqual(fs.readdirSync(path.dirname(output)).sort(), [name, name + ".sha256"]);
}

test("publication rejects a lone prior archive or checksum and preserves its bytes", async (t) => {
  const { output, bytes, out } = await archiveFixture(t);
  for (const [prior, contents] of [[output, bytes], [output + ".sha256", receipt(output, bytes)]]) {
    fs.writeFileSync(prior, contents);
    await assert.rejects(publish(output, bytes, dev), /output exists/);
    assert.deepEqual(fs.readFileSync(prior), contents);
    assert.deepEqual(fs.readdirSync(out), [path.basename(prior)]);
    fs.unlinkSync(prior);
  }
});

test("publication rejects a different valid package or a mismatching prior checksum", async (t) => {
  const { output, bytes } = await archiveFixture(t);
  const alternate = await archiveFixture(t, { readme: Buffer.from("alternate package bytes") });
  assert.notDeepEqual(alternate.bytes, bytes);

  await publish(output, alternate.bytes, dev);
  await assert.rejects(publish(output, bytes, dev), /output exists/);
  assertOutput(output, alternate.bytes);

  fs.writeFileSync(output, bytes);
  const priorReceipt = receipt(output, alternate.bytes);
  await assert.rejects(publish(output, bytes, dev), /output exists/);
  assert.deepEqual(fs.readFileSync(output), bytes);
  assert.deepEqual(fs.readFileSync(output + ".sha256"), priorReceipt);
});

test("publication refuses same-name symlinks even when their target bytes match", async (t) => {
  const { output, bytes, out } = await archiveFixture(t);
  for (const linkSuffix of ["", ".sha256"]) {
    const link = output + linkSuffix;
    const regular = output + (linkSuffix ? "" : ".sha256");
    const checksum = receipt(output, bytes);
    const matching = linkSuffix ? checksum : bytes;
    const target = path.join(path.dirname(out), "symlink-target");
    fs.writeFileSync(target, matching);
    try {
      fs.symlinkSync(target, link, "file");
    } catch (error) {
      if (process.platform !== "win32" || !["EACCES", "EPERM", "ENOSYS"].includes(error.code)) throw error;
      t.skip("Windows test account cannot create file symlinks");
      return;
    }
    const other = linkSuffix ? bytes : checksum;
    fs.writeFileSync(regular, other);
    await assert.rejects(publish(output, bytes, dev), /output exists/);
    assert.equal(fs.readlinkSync(link), target);
    assert.deepEqual(fs.readFileSync(target), matching);
    assert.deepEqual(fs.readFileSync(regular), other);
    fs.unlinkSync(link);
    fs.unlinkSync(regular);
  }
});

function writer(t, output, input) {
  const worker = new Worker(`
    const fs = require("node:fs");
    const { parentPort, workerData } = require("node:worker_threads");
    const { publish } = require(workerData.packageModule);
    const bytes = fs.readFileSync(workerData.input);
    parentPort.once("message", async () => {
      try {
        const digest = await publish(workerData.output, bytes, workerData.dev);
        parentPort.postMessage({ digest });
      } catch (error) {
        parentPort.postMessage({ error: error.message, code: error.code });
      }
    });
    parentPort.postMessage("ready");
  `, { eval: true, workerData: { packageModule, output, input, dev } });
  t.after(() => worker.terminate());
  return {
    ready: once(worker, "message"),
    start() {
      const result = once(worker, "message");
      worker.postMessage("publish");
      return result.then(([value]) => value);
    },
  };
}

test("concurrent writers leave exactly one matching archive and checksum", { timeout: 15000 }, async (t) => {
  const first = await archiveFixture(t);
  const second = await archiveFixture(t, { readme: Buffer.from("other writer") });
  const writers = [first, second].map(({ input }) => writer(t, first.output, input));
  await Promise.all(writers.map(({ ready }) => ready));
  const results = await Promise.all(writers.map((worker) => worker.start()));
  const winner = results.findIndex((result) => result.digest);
  assert.notEqual(winner, -1, JSON.stringify(results));
  const loser = results[1 - winner];
  assert.ok(loser.code === "EEXIST" || /output exists/.test(loser.error), JSON.stringify(loser));
  const bytes = [first, second][winner].bytes;
  assert.equal(results[winner].digest, digest(bytes));
  assertOutput(first.output, bytes);
});

test("failure linking the checksum rolls back only this writer's archive", async (t) => {
  const { output, bytes, name, out } = await archiveFixture(t);
  const checksumPath = output + ".sha256";
  const otherChecksum = Buffer.from("other writer's checksum");
  const otherArchive = Buffer.from("other writer's archive");
  const realLink = fs.linkSync;
  let replaceArchive = false;
  t.mock.method(fs, "linkSync", (source, target) => {
    if (target !== checksumPath) return realLink(source, target);
    assert.deepEqual(fs.readFileSync(output), bytes);
    if (replaceArchive) {
      fs.unlinkSync(output);
      fs.writeFileSync(output, otherArchive, { flag: "wx" });
    }
    fs.writeFileSync(checksumPath, otherChecksum, { flag: "wx" });
    throw Object.assign(new Error("simulated checksum link collision"), { code: "EEXIST" });
  });

  await assert.rejects(publish(output, bytes, dev), /simulated checksum link collision/);
  assert.deepEqual(fs.readdirSync(out), [name + ".sha256"]);
  assert.deepEqual(fs.readFileSync(checksumPath), otherChecksum);
  fs.unlinkSync(checksumPath);

  replaceArchive = true;
  await assert.rejects(publish(output, bytes, dev), /simulated checksum link collision/);
  assert.deepEqual(fs.readdirSync(out).sort(), [name, name + ".sha256"]);
  assert.deepEqual(fs.readFileSync(output), otherArchive);
  assert.deepEqual(fs.readFileSync(checksumPath), otherChecksum);
});

test("identical dev output is idempotent while controlled output requires a fresh directory", async (t) => {
  for (const channel of ["dev", "release"]) {
    const { output, bytes } = await archiveFixture(t, { channel });
    const options = { ...dev, channel };
    assert.equal(await publish(output, bytes, options), digest(bytes));
    const files = [output, output + ".sha256"];
    const stamp = new Date("2020-01-02T00:00:00Z");
    for (const file of files) fs.utimesSync(file, stamp, stamp);
    const original = files.map((file) => fs.statSync(file));

    if (channel === "dev") assert.equal(await publish(output, bytes, options), digest(bytes));
    else await assert.rejects(publish(output, bytes, options), /output exists/);
    assertOutput(output, bytes);
    for (const [index, file] of files.entries()) {
      const stat = fs.statSync(file);
      assert.equal(stat.ino, original[index].ino);
      assert.equal(stat.mtimeMs, original[index].mtimeMs);
    }
  }
});

test("an invalid package fails verification before any public link is attempted", async (t) => {
  const { output, out } = await archiveFixture(t);
  const link = t.mock.method(fs, "linkSync", () => assert.fail("invalid package reached publication"));
  await assert.rejects(publish(output, Buffer.from("not a tar archive"), dev), /cannot read archive/);
  assert.equal(link.mock.callCount(), 0);
  assert.deepEqual(fs.readdirSync(out), []);
});

const gitEnv = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")));
Object.assign(gitEnv, {
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CONFIG_GLOBAL: os.devNull,
  GIT_OPTIONAL_LOCKS: "0",
  GIT_NO_LAZY_FETCH: "1",
  GIT_NO_REPLACE_OBJECTS: "1",
  GIT_TERMINAL_PROMPT: "0",
});

function git(root, args) {
  const result = spawnSync("git", args, { cwd: root, env: gitEnv, encoding: "utf8", timeout: 15000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function findSource() {
  for (const root of [path.resolve(__dirname, "../.."), process.cwd()]) {
    if (!fs.existsSync(path.join(root, ".git"))) continue;
    const result = spawnSync("git", ["rev-parse", "--show-toplevel"], { cwd: root, env: gitEnv, encoding: "utf8" });
    if (result.status === 0 && fs.realpathSync(root) === fs.realpathSync(result.stdout.trim())) {
      return fs.realpathSync(root);
    }
  }
  return null;
}

function checkout(source, root) {
  const objectFormat = git(source, ["rev-parse", "--show-object-format"]);
  const head = git(source, ["rev-parse", "--verify", "HEAD"]);
  const objects = git(source, ["rev-parse", "--path-format=absolute", "--git-path", "objects"]);
  fs.mkdirSync(root);
  git(root, ["init", "--quiet", "--template=", "--object-format=" + objectFormat]);
  // Only the fixture index and working files are written. Git reads the source
  // objects through the alternate and never creates a commit or worktree there.
  const info = path.join(root, ".git", "objects", "info");
  fs.mkdirSync(info, { recursive: true });
  fs.writeFileSync(path.join(info, "alternates"), objects + "\n");
  fs.writeFileSync(path.join(root, ".git", "HEAD"), head + "\n");
  git(root, ["config", "--local", "core.autocrlf", "false"]);
  git(root, ["read-tree", "HEAD"]);
  git(root, ["checkout-index", "--all"]);
  assert.equal(git(root, ["status", "--porcelain"]), "");
}

const source = findSource();
test("controlled input digest accepts a full checkout and rejects missing or converted bytes", {
  skip: source ? false : "requires Git and the repository checkout",
  timeout: 30000,
}, (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-controlled-checkout-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const first = path.join(root, "first source");
  const second = path.join(root, "second source");
  checkout(source, first);
  checkout(source, second);
  const original = inputDigest(true, first);
  assert.match(original, /^[a-f0-9]{64}$/);
  assert.equal(inputDigest(true, second), original);

  const tracked = "Cargo.toml";
  const file = path.join(second, tracked);
  const bytes = fs.readFileSync(file);
  git(second, ["update-index", "--skip-worktree", "--", tracked]);
  fs.unlinkSync(file);
  assert.equal(git(second, ["status", "--porcelain"]), "");
  assert.throws(() => inputDigest(true, second), /incomplete|source inputs|cannot open|No such file/i);
  fs.writeFileSync(file, bytes);
  git(second, ["update-index", "--no-skip-worktree", "--", tracked]);
  assert.equal(inputDigest(true, second), original);

  git(second, ["update-index", "--assume-unchanged", "--", tracked]);
  const crlf = Buffer.from(bytes.toString("utf8").replace(/\r?\n/g, "\r\n"));
  assert.notDeepEqual(crlf, bytes);
  fs.writeFileSync(file, crlf);
  assert.equal(git(second, ["status", "--porcelain"]), "");
  assert.throws(() => inputDigest(true, second), /source files differ.*committed bytes/);
  assert.notEqual(inputDigest(false, second), original);
  assert.equal(inputDigest(true, first), original);
});
