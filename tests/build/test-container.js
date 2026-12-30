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
  for (const dir of ["src/scripts/build", "src/target", "src/dist", "sdk", "common", "tmp"]) {
    fs.mkdirSync(path.join(root, dir), { recursive: true });
  }
  const src = path.join(root, "src");
  fs.writeFileSync(path.join(src, "scripts/build/build.js"), `
    const fs = require("node:fs");
    module.exports.hasXwinCache = sdk => fs.statSync(sdk + "/xwin/DONE", { throwIfNoEntry: false })?.size > 0;
    if (require.main !== module) return;
    const env = process.env;
    const args = process.argv.slice(2);
    const result = { args, output: env.CARGO_TARGET_DIR, cargo: env.CARGO_HOME, sdk: env.XWIN_CACHE_DIR };
    if (env.GIT_DIR) result.git = require("node:child_process").execFileSync(
      "git", ["rev-parse", "--show-toplevel"], {encoding: "utf8"}).trim();
    if (args.includes("--package")) result.dependency = require("sample");
    console.log(JSON.stringify(result));
    process.exitCode = Number(env.CHILD_STATUS || 0);
  `);
  function run(service, args, overrides = {}) {
    const env = { PATH: process.env.PATH, NEXCAB_RELEASE_CHANNEL: "dev", GIT_OPTIONAL_LOCKS: "0", ...overrides };
    const mounts = ["common", "sdk", "tmp"].map(dir => path.join(root, dir));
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
  const { services } = JSON.parse(result.stdout);
  for (const name of ["build", "windows-cross"]) {
    const service = services[name];
    assert.equal(service.network_mode, "none");
    assert.equal(service.platform, "linux/amd64");
    assert.equal(service.pull_policy, "never");
    assert.equal(service.build.context, path.resolve(docker, "../../.."));
    const mounts = Object.fromEntries(service.volumes.map(mount => [mount.target, mount]));
    assert.equal(mounts["/src"].read_only, true);
    assert.equal(mounts["/git-common"].read_only, true);
    assert.equal(mounts["/git-common"].source, env.NEXCAB_GIT_COMMON_DIR);
    assert.deepEqual(service.volumes.filter(m => !m.read_only).map(m => m.target).sort(), ["/src/dist", "/src/target"]);
    assert.equal(mounts["/src/dist"].source, env.NEXCAB_DIST_DIR);
    if (name === "build") assert.equal(mounts["/sdk"], undefined);
    else {
      assert.equal(mounts["/sdk"].source, env.NEXCAB_XWIN_CACHE);
      assert.equal(mounts["/sdk"].read_only, true);
    }
  }
});

test("Linux builds pass the fixed triple and propagate build failures", { skip: !linux }, t => {
  const { run, src } = checkout(t);
  const result = run("build", ["--debug", "--offline"], { CHILD_STATUS: "19" });
  assert.equal(result.status, 19, result.stderr);
  const output = path.join(src, "target/container/build");
  assert.deepEqual(JSON.parse(result.stdout), {
    args: ["--target", "x86_64-unknown-linux-musl", "--debug", "--offline"],
    output, cargo: path.join(output, "cargo"),
  });
  for (const args of [["--debug", "--package"], ["--target", "other"], ["--docker"], ["--out", "out"]]) {
    assert.equal(run("build", args).status, 2);
  }
  assert.deepEqual(fs.readdirSync(path.join(src, "target")), []);
});

test("dev linked checkouts resolve Git from a read-only common directory", { skip: !linux }, t => {
  const { root, run, src } = checkout(t);
  fs.writeFileSync(path.join(src, ".git"), "gitdir: C:/checkout/.git/worktrees/task\n");
  assert.match(run("build", []).stderr, /NEXCAB_GIT_COMMON_DIR/);
  const git = path.join(root, "common/worktrees/task");
  for (const dir of ["objects", "refs", "worktrees/task"]) fs.mkdirSync(path.join(root, "common", dir), { recursive: true });
  fs.writeFileSync(path.join(git, "commondir"), "../..\n");
  fs.writeFileSync(path.join(git, "HEAD"), "ref: refs/heads/main\n");
  const dev = run("build", []);
  assert.equal(dev.status, 0, dev.stderr);
  assert.equal(JSON.parse(dev.stdout).git, src);
  const release = run("build", [], { NEXCAB_RELEASE_CHANNEL: "release" });
  assert.notEqual(release.status, 0);
  assert.match(release.stderr, /full standalone Git checkout/);
});

test("cross builds require dev and a private SDK, checks do not copy it", { skip: !linux }, t => {
  const { root, run } = checkout(t);
  const invoke = (...args) => run("windows-cross", args);
  assert.equal(invoke().status, 3);
  const sdk = path.join(root, "sdk");
  fs.mkdirSync(path.join(sdk, "xwin"));
  fs.symlinkSync("/missing/host-tool", path.join(sdk, "clang-cl"));
  fs.writeFileSync(path.join(sdk, "xwin/DONE"), "");
  assert.match(invoke().stderr, /NEXCAB_XWIN_CACHE/);
  fs.writeFileSync(path.join(sdk, "xwin/DONE"), "fixture");
  assert.notEqual(run("windows-cross", [], { NEXCAB_RELEASE_CHANNEL: "candidate" }).status, 0);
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
  const result = run("build", ["--offline", "--package", "--out", "/src/dist"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout.trim().split("\n").at(-1)).dependency, "locked");
});
