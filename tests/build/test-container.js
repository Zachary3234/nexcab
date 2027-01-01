"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const docker = path.resolve(__dirname, "../../scripts/build/docker");
const compose = path.resolve(docker, "../compose.yaml");
const linux = process.platform === "linux";

function checkout(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "container test-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const dir of ["src/scripts/build", "src/target", "src/dist", "sdk", "common", "tmp", "managed"]) {
    fs.mkdirSync(path.join(root, dir), { recursive: true });
  }
  const src = path.join(root, "src");
  fs.writeFileSync(path.join(src, "scripts/build/build.js"), `
    const fs = require("node:fs");
    module.exports.hasXwinCache = process.env.REAL_CHECK
      ? require(${JSON.stringify(path.join(docker, "../build.js"))}).hasXwinCache
      : sdk => fs.statSync(sdk + "/xwin/DONE", { throwIfNoEntry: false })?.size > 0;
    if (require.main !== module) return;
    const env = process.env;
    const args = process.argv.slice(2);
    const result = { args, output: env.CARGO_TARGET_DIR, cargo: env.CARGO_HOME, sdk: env.XWIN_CACHE_DIR };
    if (env.XWIN_ARCH) result.arch = env.XWIN_ARCH;
    if (env.GIT_DIR) result.git = require("node:child_process").execFileSync(
      "git", ["rev-parse", "--show-toplevel"], {encoding: "utf8"}).trim();
    if (args.includes("--package")) result.dependency = require("sample");
    console.log(JSON.stringify(result));
    process.exitCode = Number(env.CHILD_STATUS || 0);
  `);
  function run(service, args, overrides = {}) {
    const env = { PATH: process.env.PATH, NEXCAB_RELEASE_CHANNEL: "dev", GIT_OPTIONAL_LOCKS: "0", ...overrides };
    const mounts = ["common", "sdk", "tmp", "managed"].map(dir => path.join(root, dir));
    return spawnSync(process.execPath, ["-e", `
      const { main } = require(process.argv[1]);
      process.exitCode = main(...JSON.parse(process.argv[2]));
    `, path.join(docker, "entry.js"), JSON.stringify([service, args, ...mounts])], { cwd: src, encoding: "utf8", env });
  }
  return { root, src, run };
}

test("Compose isolates the checkout, SDK and Git metadata from writable outputs", t => {
  const check = spawnSync("docker", ["compose", "version"], { encoding: "utf8" });
  if (check.status !== 0) return t.skip("Docker Compose unavailable");
  const { root } = checkout(t);
  const env = {
    ...process.env, NEXCAB_NETWORK_MODE: "none", NEXCAB_GIT_COMMON_DIR: path.join(root, "common"),
    NEXCAB_XWIN_CACHE: path.join(root, "sdk"), NEXCAB_DIST_DIR: path.join(root, "src/dist"),
  };
  const result = spawnSync("docker", ["compose", "-f", compose, "config", "--format", "json"],
    { cwd: root, env, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const { services, volumes } = JSON.parse(result.stdout);
  assert.ok(volumes.xwin.name);
  assert.deepEqual(Object.keys(services).sort(), ["linux-musl", "verify", "windows-gnu", "windows-xwin"]);
  assert.equal(services.verify.network_mode, "none");
  assert.equal(services.verify.read_only, true);
  assert.equal(services.verify.volumes, undefined);
  assert.deepEqual(services.verify.tmpfs, ["/tmp:rw,nosuid,nodev,mode=1777"]);
  for (const name of ["linux-musl", "windows-gnu", "windows-xwin"]) {
    const service = services[name];
    assert.deepEqual(service.tmpfs, ["/tmp:rw,nosuid,nodev,mode=1777"]);
    assert.equal(service.network_mode, "none");
    assert.equal(service.platform, "linux/amd64");
    assert.equal(service.pull_policy, "never");
    assert.equal(service.build.context, path.resolve(docker, "../../.."));
    const mounts = Object.fromEntries(service.volumes.map(mount => [mount.target, mount]));
    assert.equal(mounts["/src"].read_only, true);
    assert.equal(mounts["/git-common"].read_only, true);
    assert.equal(mounts["/git-common"].source, env.NEXCAB_GIT_COMMON_DIR);
    const writable = ["/dist", "/src/target"];
    if (name === "windows-xwin") writable.push("/xwin-cache");
    assert.deepEqual(service.volumes.filter(m => !m.read_only).map(m => m.target).sort(), writable);
    assert.equal(mounts["/dist"].source, env.NEXCAB_DIST_DIR);
    assert.equal(service.environment.NEXCAB_DIST_DIR, "/dist");
    if (name !== "windows-xwin") {
      assert.equal(service.environment.NEXCAB_XWIN_EXTERNAL, undefined);
      assert.equal(mounts["/sdk"], undefined);
      assert.equal(mounts["/xwin-cache"], undefined);
    } else {
      assert.equal(service.environment.NEXCAB_XWIN_EXTERNAL, "1");
      assert.equal(service.environment.NEXCAB_NETWORK_MODE, "none");
      assert.equal(mounts["/sdk"].source, env.NEXCAB_XWIN_CACHE);
      assert.equal(mounts["/sdk"].read_only, true);
      assert.equal(mounts["/xwin-cache"].type, "volume");
      assert.equal(mounts["/xwin-cache"].source, "xwin");
      assert.equal(mounts["/xwin-cache"].volume.nocopy, true);
    }
  }
  const verification = spawnSync("docker", ["compose", "-f", compose, "config", "--format", "json", "linux-verify"],
    { cwd: root, env, encoding: "utf8" });
  assert.equal(verification.status, 0, verification.stderr);
  assert.deepEqual(JSON.parse(verification.stdout).services["linux-verify"].tmpfs,
    ["/tmp:rw,nosuid,nodev,exec,mode=1777"]);
});

test("Linux builds pass the fixed triple and propagate build failures", { skip: !linux }, t => {
  const { run, src } = checkout(t);
  const result = run("linux-musl", ["--debug", "--offline"], { CHILD_STATUS: "19" });
  assert.equal(result.status, 19, result.stderr);
  const output = path.join(src, "target/container/linux-musl");
  assert.deepEqual(JSON.parse(result.stdout), {
    args: ["--target", "x86_64-unknown-linux-musl", "--debug", "--offline"],
    output, cargo: path.join(output, "cargo"),
  });
  for (const args of [["--debug", "--package"], ["--target", "other"], ["--docker"], ["--out", "out"]]) {
    assert.equal(run("linux-musl", args).status, 2);
  }
  assert.deepEqual(fs.readdirSync(path.join(src, "target")), []);
});

test("Linux container verification forwards the mode, offline flag and mounted build paths", { skip: !linux }, t => {
  const { run, src } = checkout(t);
  const checks = path.join(src, "scripts/checks");
  fs.mkdirSync(checks);
  fs.writeFileSync(path.join(checks, "verify.js"), `exports.verifyContainer = (mode, offline, env) => {
    console.log(JSON.stringify({ mode, offline, output: env.CARGO_TARGET_DIR, cargo: env.CARGO_HOME }));
    return 19;
  };`);
  const result = run("linux-musl", ["--verify", "rust", "--offline"], { PATH: "" });
  const output = path.join(src, "target/container/linux-musl");
  assert.equal(result.status, 19, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { mode: "rust", offline: true, output, cargo: path.join(output, "cargo") });
  assert.equal(run("windows-gnu", ["--verify", "rust"], { PATH: "" }).status, 2);
});

test("Windows GNU uses its own target without Microsoft inputs", { skip: !linux }, t => {
  const { run, src } = checkout(t);
  const output = path.join(src, "target/container/windows-gnu");
  const result = run("windows-gnu", ["--offline"]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {
    args: ["--target", "x86_64-pc-windows-gnu", "--offline"], output, cargo: path.join(output, "cargo"),
  });
  for (const service of ["windows-gnu", "linux-musl"]) {
    assert.equal(run(service, ["--accept-microsoft-license"]).status, 2);
    assert.equal(run(service, ["--crt", "static"]).status, 2);
  }
  for (const channel of ["candidate", "release"]) {
    assert.match(run("windows-gnu", [], { NEXCAB_RELEASE_CHANNEL: channel }).stderr, /dev channel/);
  }
  assert.equal(run("windows-xwin", ["--crt", "bogus"]).status, 2);
  assert.equal(run("unsupported", []).status, 2);
});

test("dev linked checkouts resolve Git from a read-only common directory", { skip: !linux }, t => {
  const { root, run, src } = checkout(t);
  fs.writeFileSync(path.join(src, ".git"), "gitdir: C:/checkout/.git/worktrees/task\n");
  assert.match(run("linux-musl", []).stderr, /NEXCAB_GIT_COMMON_DIR/);
  const git = path.join(root, "common/worktrees/task");
  for (const dir of ["objects", "refs", "worktrees/task"]) fs.mkdirSync(path.join(root, "common", dir), { recursive: true });
  fs.writeFileSync(path.join(git, "commondir"), "../..\n");
  fs.writeFileSync(path.join(git, "HEAD"), "ref: refs/heads/main\n");
  const dev = run("linux-musl", []);
  assert.equal(dev.status, 0, dev.stderr);
  assert.equal(JSON.parse(dev.stdout).git, src);
  const release = run("linux-musl", [], { NEXCAB_RELEASE_CHANNEL: "release" });
  assert.notEqual(release.status, 0);
  assert.match(release.stderr, /full standalone Git checkout/);
});

test("cross builds require dev and a private SDK, checks do not copy it", { skip: !linux }, t => {
  const { root, run } = checkout(t);
  const invoke = (...args) => run("windows-xwin", args, { NEXCAB_XWIN_EXTERNAL: "1" });
  assert.equal(invoke().status, 3);
  const sdk = path.join(root, "sdk");
  fs.mkdirSync(path.join(sdk, "xwin"));
  fs.symlinkSync("/missing/host-tool", path.join(sdk, "clang-cl"));
  fs.writeFileSync(path.join(sdk, "xwin/DONE"), "");
  assert.match(invoke().stderr, /NEXCAB_XWIN_CACHE/);
  fs.writeFileSync(path.join(sdk, "xwin/DONE"), "fixture");
  assert.notEqual(run("windows-xwin", [], { NEXCAB_RELEASE_CHANNEL: "candidate" }).status, 0);
  assert.equal(JSON.parse(invoke("--check").stdout).sdk, sdk);
  assert.deepEqual(fs.readdirSync(path.join(root, "tmp")), []);
  const result = invoke("--offline");
  assert.equal(result.status, 0, result.stderr);
  const data = JSON.parse(result.stdout);
  assert.deepEqual(data.args, ["--target", "x86_64-pc-windows-msvc", "--offline"]);
  assert.equal(data.sdk, path.join(root, "tmp/xwin-cache"));
  assert.deepEqual(fs.readdirSync(data.sdk), ["xwin"]);
  fs.writeFileSync(path.join(data.sdk, "xwin/DONE"), "changed");
  assert.equal(fs.readFileSync(path.join(sdk, "xwin/DONE"), "utf8"), "fixture");
});

const consent = "--accept-microsoft-license";
function managedFixture(t) {
  const { root, run } = checkout(t);
  const cache = path.join(root, "managed");
  const log = path.join(root, "calls");
  // Isolate PATH so a failing assertion can never start the real downloader.
  const bin = path.join(root, "tools");
  fs.mkdirSync(bin);
  fs.symlinkSync(process.execPath, path.join(bin, "node"));
  fs.writeFileSync(path.join(bin, "cargo"), `#!/usr/bin/env node
    const fs = require("node:fs");
    const dir = process.env.XWIN_CACHE_DIR + "/xwin";
    fs.appendFileSync(process.env.LOG, JSON.stringify({
      args: process.argv.slice(2), arch: process.env.XWIN_ARCH, variant: process.env.XWIN_VARIANT,
    }) + "\\n");
    for (const file of ["sdk/lib/um/x86_64/kernel32.lib", "sdk/lib/ucrt/x86_64/libucrt.lib",
                        "crt/lib/x86_64/libcmt.lib", "crt/lib/x86_64/vcruntime.lib", "crt/lib/x86_64/libvcruntime.lib",
                        "sdk/include/um/windows.h", "sdk/include/shared/minwindef.h",
                        "sdk/include/ucrt/stdio.h", "crt/include/vcruntime.h"]) {
      fs.mkdirSync(require("node:path").dirname(dir + "/" + file), { recursive: true });
      fs.writeFileSync(dir + "/" + file, "fixture");
    }
    if (process.env.FAIL) process.exit(17);
    if (process.env.RACE) fs.mkdirSync(process.env.RACE);
    fs.writeFileSync(dir + "/DONE", "x86_64\\nWin11SDK_10.0.26100_libs_x86_64.msi\\n" +
      (process.env.BAD ? "wrong" : "Microsoft.VC.14.44.17.14.CRT.x64.Desktop.base.vsix"));
  `, { mode: 0o700 });
  const invoke = (args, env = {}, service = "windows-xwin") => run(service, args, {
    PATH: bin, LOG: log, REAL_CHECK: "1", ...env,
  });
  return { root, cache, log, invoke };
}

test("only explicit consent on an online Windows dev build can populate a private cache", { skip: !linux }, t => {
  const { cache, log, invoke } = managedFixture(t);
  for (const args of [[], ["--check"], ["--offline"]]) {
    const result = invoke(args);
    assert.equal(result.status, 3, result.stderr);
    assert.match(result.stderr, /--accept-microsoft-license/);
  }
  for (const option of ["--check", "--offline"]) assert.equal(invoke([consent, option]).status, 2);
  assert.equal(invoke([consent], {}, "linux-musl").status, 2);
  assert.equal(invoke([consent], { NEXCAB_XWIN_EXTERNAL: "1" }).status, 2);
  assert.equal(invoke([consent], { NEXCAB_NETWORK_MODE: "none" }).status, 2);
  for (const channel of ["candidate", "release"]) {
    assert.match(invoke([consent], { NEXCAB_RELEASE_CHANNEL: channel }).stderr, /dev channel/);
  }
  assert.deepEqual(fs.readdirSync(cache), []);
  assert.equal(fs.existsSync(log), false);
});

test("managed x64 SDK is prepared once, reused offline and never supersedes an explicit input", { skip: !linux }, t => {
  const { cache, log, invoke } = managedFixture(t);
  const first = invoke([consent, "--debug"]);
  assert.equal(first.status, 0, first.stderr);
  const data = JSON.parse(first.stdout.trim().split("\n").at(-1));
  assert.deepEqual(data.args, ["--target", "x86_64-pc-windows-msvc", "--debug"]);
  assert.equal(data.arch, "x86_64");
  assert.notEqual(data.sdk, cache);
  fs.writeFileSync(path.join(data.sdk, "xwin/DONE"), "changed");
  assert.equal(JSON.parse(invoke(["--check"]).stdout).sdk, cache);
  assert.equal(invoke(["--offline"]).status, 0);
  assert.equal(invoke([consent]).status, 0);
  assert.equal(invoke([], { NEXCAB_XWIN_EXTERNAL: "1" }).status, 3);
  assert.deepEqual(JSON.parse(fs.readFileSync(log, "utf8")), {
    args: ["xwin", "cache", "xwin", "--xwin-version", "17", "--xwin-sdk-version", "10.0.26100",
      "--xwin-crt-version", "14.44.17.14"], arch: "x86_64", variant: "desktop",
  });
  assert.deepEqual(fs.readdirSync(cache), ["xwin"]);
});

test("failed or mismatched SDK preparation cannot publish or replace a cache", { skip: !linux }, t => {
  const { cache, log, invoke } = managedFixture(t);
  assert.equal(invoke([consent], { FAIL: "1" }).status, 17);
  assert.deepEqual(fs.readdirSync(cache), []);
  assert.match(invoke([consent], { BAD: "1" }).stderr, /incomplete or has an unexpected version/);
  assert.deepEqual(fs.readdirSync(cache), []);
  const other = path.join(cache, "xwin");
  assert.notEqual(invoke([consent], { RACE: other }).status, 0);
  assert.deepEqual(fs.readdirSync(other), []);
  const marker = path.join(cache, "xwin/DONE");
  fs.writeFileSync(marker, "existing");
  const before = fs.readFileSync(log, "utf8");
  assert.match(invoke([consent]).stderr, /Invalid managed SDK cache/);
  assert.equal(fs.readFileSync(marker, "utf8"), "existing");
  assert.equal(fs.readFileSync(log, "utf8"), before);
});

test("invalid markers or missing headers stop before cargo-xwin can fetch implicitly", { skip: !linux }, t => {
  const { root, cache, invoke } = managedFixture(t);
  const result = invoke([consent]);
  assert.equal(result.status, 0, result.stderr);
  const dir = path.join(cache, "xwin");
  const marker = path.join(dir, "DONE");
  const original = fs.readFileSync(marker);
  for (const invalid of [Buffer.concat([Buffer.from("\n"), original]),
    Buffer.concat([original, Buffer.from([10, 255])]), Buffer.concat([Buffer.from("\uFEFF"), original])]) {
    fs.writeFileSync(marker, invalid);
    assert.equal(invoke(["--offline"]).status, 3);
  }
  const copy = path.join(root, "elsewhere");
  fs.writeFileSync(copy, original);
  fs.unlinkSync(marker);
  fs.symlinkSync(copy, marker);
  assert.equal(invoke([]).status, 3);
  fs.unlinkSync(marker);
  fs.writeFileSync(marker, original);
  fs.symlinkSync(dir, path.join(root, "sdk/xwin"));
  assert.equal(invoke(["--check"], { NEXCAB_XWIN_EXTERNAL: "1" }).status, 3);
  for (const name of ["sdk/include/um/windows.h", "crt/include/vcruntime.h", "crt/lib/x86_64/libvcruntime.lib"]) {
    const file = path.join(dir, name);
    fs.renameSync(file, file + ".away");
    assert.equal(invoke(["--check"]).status, 3);
    fs.renameSync(file + ".away", file);
  }
  assert.equal(invoke(["--check"]).status, 0);
});

test("offline npm install uses the lock and ignores host node_modules", { skip: !linux }, t => {
  const { run, src, root } = checkout(t);
  const module = { name: "sample", version: "1.0.0" };
  const project = { name: "demo", version: "1.0.0", devDependencies: { sample: "file:sample" } };
  const packages = { "": project, sample: module, "node_modules/sample": { resolved: "sample", link: true } };
  fs.writeFileSync(path.join(src, "package.json"), JSON.stringify(project));
  fs.writeFileSync(path.join(src, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages }));
  fs.mkdirSync(path.join(src, "node_modules"));
  fs.writeFileSync(path.join(src, "node_modules/sample.js"), 'throw new Error("host dependency loaded");');
  const sample = path.join(root, "tmp/sample");
  fs.mkdirSync(sample);
  fs.writeFileSync(path.join(sample, "package.json"), JSON.stringify(module));
  fs.writeFileSync(path.join(sample, "index.js"), 'module.exports = "locked";');
  const result = run("linux-musl", ["--offline", "--package", "--out", "/dist"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout.trim().split("\n").at(-1)).dependency, "locked");
});
