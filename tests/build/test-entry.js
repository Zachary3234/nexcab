"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { describe, test } = require("node:test");

const scripts = path.resolve(__dirname, "../../scripts");

function findExecutable(name) {
  for (const directory of (process.env.PATH || "").split(path.delimiter)) {
    const candidate = path.join(directory, name);
    if (path.isAbsolute(candidate) && fs.existsSync(candidate)) return candidate;
  }
  return null;
}

const shells = [
  {
    name: "Bash",
    executable: process.platform === "win32" ? null : findExecutable("bash"),
    script: "build.sh",
    launch: [],
    flag: (option) => "--" + option,
    service: "build",
    target: "x86_64-unknown-linux-musl",
  },
  {
    name: "PowerShell",
    executable: process.platform === "win32"
      ? findExecutable("pwsh.exe") || findExecutable("powershell.exe")
      : findExecutable("pwsh"),
    script: "build.ps1",
    launch: ["-NoLogo", "-NoProfile", "-NonInteractive", "-File"],
    flag: (option) => "-" + option[0].toUpperCase() + option.slice(1),
    service: "windows-cross",
    target: "x86_64-pc-windows-msvc",
  },
];

function fixture(t, shell, { node = true, docker = true, linked = false } = {}) {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-entry-"));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  const root = path.join(temp, "source tree");
  const bin = path.join(temp, "mock programs");
  const sdk = path.join(temp, "private cache");
  const log = path.join(temp, "calls");
  const launcher = path.join(root, "scripts", shell.script);
  const entry = path.join(root, "scripts", "build", "build.js");
  const compose = path.join(root, "scripts", "build", "compose.yaml");
  fs.mkdirSync(path.dirname(entry), { recursive: true });
  fs.mkdirSync(path.join(sdk, "xwin"), { recursive: true });
  fs.writeFileSync(path.join(sdk, "xwin", "DONE"), "prepared\n");
  fs.mkdirSync(bin);
  fs.copyFileSync(path.join(scripts, shell.script), launcher);
  fs.writeFileSync(entry, "// Mocked build entry.\n");
  fs.writeFileSync(compose, "services: {}\n");

  const common = path.join(temp, "ownership tree", ".git");
  if (linked) {
    const gitdir = path.join(common, "worktrees", "sample");
    fs.mkdirSync(gitdir, { recursive: true });
    fs.writeFileSync(path.join(root, ".git"), "gitdir: " + path.relative(root, gitdir) + "\r\n");
    fs.writeFileSync(path.join(gitdir, "commondir"), "../..\r\n");
  }

  const mock = path.join(bin, "mock.js");
  fs.writeFileSync(mock, `
    const fs = require("node:fs");
    const env = process.env;
    const [command, ...args] = process.argv.slice(2);
    const stdin = args.includes("-") ? fs.readFileSync(0, "utf8") : null;
    fs.appendFileSync(env.MOCK_LOG, JSON.stringify({
      command, args, stdin, cwd: process.cwd(),
      common: env.NEXCAB_GIT_COMMON_DIR || null,
      network: env.NEXCAB_NETWORK_MODE || null
    }) + "\\n");
    if (command === "node") {
      if (args[0] === "--version") {
        if (env.MOCK_NODE_FAILURE) {
          console.error("failed Node probe");
          process.exitCode = Number(env.MOCK_NODE_FAILURE);
        } else console.log(env.MOCK_NODE_VERSION || "v20.0.0");
      }
      else if (args.includes("--check")) {
        console.log("mock native check");
        if (env.MOCK_PROBE === "1") console.error("npm development dependencies missing");
        process.exitCode = Number(env.MOCK_PROBE || 0);
      } else {
        console.log("mock native build");
        process.exitCode = Number(env.MOCK_NATIVE_EXIT || 0);
      }
    } else if (args[0] === "info") {
      if (env.MOCK_DAEMON_FAILURE) {
        console.error("mock daemon not reachable");
        process.exitCode = 1;
      } else console.log(env.MOCK_ENGINE || "linux");
    } else if (args.includes("config")) {
      console.log("nexcab-mock:cache");
    } else if (args[0] === "image") {
      process.exitCode = env.MOCK_MISSING_IMAGE ? 1 : 0;
    } else if (args.includes("run")) {
      process.exitCode = Number(env.MOCK_DOCKER_EXIT || 0);
    } else if (args.join(" ") !== "compose version") {
      throw new Error("unexpected docker invocation: " + args.join(" "));
    }
  `);

  function writeExecutable(name) {
    if (process.platform === "win32") {
      fs.writeFileSync(path.join(bin, name + ".cmd"),
        `@"${process.execPath}" "${mock}" ${name} %*\r\n`);
    } else {
      const quote = (value) => "'" + value.replaceAll("'", "'\\''") + "'";
      fs.writeFileSync(path.join(bin, name),
        `#!/bin/sh\nexec ${quote(process.execPath)} ${quote(mock)} ${name} "$@"\n`, { mode: 0o700 });
    }
  }
  if (node) writeExecutable("node");
  if (docker) writeExecutable("docker");

  function invoke(options, env = {}) {
    fs.writeFileSync(log, "");
    const result = spawnSync(shell.executable, [...shell.launch, launcher, ...options.map(shell.flag)], {
      cwd: temp,
      encoding: "utf8",
      timeout: 15000,
      env: {
        ...process.env,
        PATH: bin,
        MOCK_LOG: log,
        NEXCAB_GIT_COMMON_DIR: "",
        NEXCAB_NETWORK_MODE: "",
        NEXCAB_XWIN_CACHE: sdk,
        NEXCAB_DIST_DIR: "",
        ...env,
      },
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    const calls = fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
    return { ...result, calls };
  }

  return { invoke, root, entry, compose, common };
}

function assertStatus(result, expected) {
  assert.equal(result.status, expected, result.stdout + result.stderr);
}

function commands(result) {
  return result.calls.map((call) => call.command);
}

function snapshot(directory) {
  const entries = fs.readdirSync(directory, { withFileTypes: true });
  return Object.fromEntries(entries.map((entry) => {
    const file = path.join(directory, entry.name);
    return [entry.name, entry.isDirectory() ? snapshot(file) : fs.readFileSync(file)];
  }));
}

for (const shell of shells) {
  describe(shell.name + " build entry", { skip: !shell.executable }, () => {
    test("rejects invalid switches before invoking any tools", (t) => {
      const { invoke } = fixture(t, shell);
      for (const args of [["bogus"], ["check", "check"], ["native", "docker"], ["package", "debug"]]) {
        const result = invoke(args);
        assertStatus(result, 2);
        assert.match(result.stderr, /Usage:/);
        assert.deepEqual(result.calls, []);
      }
    });

    test("checks native tools from the repository without running the build", (t) => {
      const { invoke, root, entry } = fixture(t, shell);
      const before = snapshot(root);
      const result = invoke(["check", "package", "offline"]);
      assertStatus(result, 0);
      assert.match(result.stdout, /mock native check/);
      assert.deepEqual(commands(result), ["node", "node"]);
      assert.equal(result.calls[1].cwd, root);
      assert.deepEqual(result.calls[1].args, [entry, "--check", "--package", "--offline"]);
      assert.deepEqual(snapshot(root), before);
    });

    test("reports a broken Node probe without falling back to Docker", (t) => {
      const { invoke } = fixture(t, shell);
      const failure = invoke([], { MOCK_NODE_FAILURE: "23" });
      assertStatus(failure, 23);
      assert.match(failure.stderr, /failed Node probe/);
      assert.deepEqual(commands(failure), ["node"]);
      const malformed = invoke([], { MOCK_NODE_VERSION: "not a version" });
      assertStatus(malformed, 1);
      assert.match(malformed.stderr, /Unexpected output from node/);
      assert.deepEqual(commands(malformed), ["node"]);
    });

    test("does not downgrade npm errors or build failures", (t) => {
      const { invoke, entry } = fixture(t, shell);
      const npm = invoke(["package"], { MOCK_PROBE: "1" });
      assertStatus(npm, 1);
      assert.match(npm.stderr, /npm development dependencies missing/);
      assert.deepEqual(commands(npm), ["node", "node"]);

      const failure = invoke(["debug", "offline"], { MOCK_NATIVE_EXIT: "23" });
      assertStatus(failure, 23);
      assert.deepEqual(commands(failure), ["node", "node", "node"]);
      assert.deepEqual(failure.calls[2].args, [entry, "--debug", "--offline"]);
    });

    test("falls back after a missing-tool probe and relays the Docker exit code", (t) => {
      const { invoke, compose, common } = fixture(t, shell, { linked: true });
      const result = invoke(["debug"], { MOCK_PROBE: "3", MOCK_DOCKER_EXIT: "17" });
      assertStatus(result, 17);
      assert.match(result.stderr, /Checking Docker Compose/);
      assert.ok(result.stdout.includes(shell.target));
      assert.deepEqual(commands(result), ["node", "node", "docker", "docker", "docker"]);
      const run = result.calls.at(-1);
      assert.deepEqual(run.args, [
        "compose", "-f", compose, "run", "--rm", "-T", "--interactive=false", "--no-deps",
        shell.service, "--debug",
      ]);
      assert.equal(run.common, common);
    });

    test("honors an explicit native environment when Node.js is too old", (t) => {
      const { invoke } = fixture(t, shell);
      const result = invoke(["native", "check"], { MOCK_NODE_VERSION: "v19.9.9" });
      assertStatus(result, 3);
      assert.match(result.stderr, /Node\.js 20 or newer/);
      assert.deepEqual(commands(result), ["node"]);
    });

    test("checks a cached Docker image without host Node.js, Git, or repository writes", (t) => {
      const { invoke, root, compose, common } = fixture(t, shell, { node: false, linked: true });
      const before = snapshot(root);
      const result = invoke(["check"]);
      assertStatus(result, 0);
      assert.ok(result.stdout.includes(path.join(root, "target", "container", shell.service)));
      assert.deepEqual(commands(result), ["docker", "docker", "docker", "docker"]);
      assert.deepEqual(result.calls[2].args, ["compose", "-f", compose, "config", "--images", shell.service]);
      assert.deepEqual(result.calls[3].args, ["image", "inspect", "nexcab-mock:cache"]);
      assert.equal(result.calls[2].common, common);
      assert.deepEqual(snapshot(root), before);
    });

    test("requires the Docker CLI and a reachable Linux daemon", (t) => {
      const withoutDocker = fixture(t, shell, { node: false, docker: false });
      const missing = withoutDocker.invoke(["check"]);
      assertStatus(missing, 3);
      assert.match(missing.stderr, /Docker is unavailable/);
      assert.deepEqual(missing.calls, []);

      const { invoke } = fixture(t, shell);
      const unreachable = invoke(["docker", "check"], { MOCK_DAEMON_FAILURE: "1" });
      assertStatus(unreachable, 3);
      assert.match(unreachable.stderr, /daemon is unavailable/);
      assert.deepEqual(commands(unreachable), ["docker", "docker"]);
    });

    test("requires an existing image offline and disables pulls, builds, and container networking", (t) => {
      const { invoke, compose, root } = fixture(t, shell);
      const missing = invoke(["docker", "offline"], { MOCK_MISSING_IMAGE: "1" });
      assertStatus(missing, 3);
      assert.match(missing.stderr, /image is unavailable/);
      assert.ok(!missing.calls.some((call) => call.args.includes("run")));

      const result = invoke(["docker", "offline", "package"]);
      assertStatus(result, 0);
      assert.ok(result.stdout.includes(path.join(root, "dist")));
      const run = result.calls.at(-1);
      assert.deepEqual(run.args, [
        "compose", "-f", compose, "-f", "-", "run", "--rm", "-T", "--interactive=false",
        "--no-deps", "--pull", "never", shell.service, "--offline", "--package",
      ]);
      assert.match(run.stdin, new RegExp("services:\\s+" + shell.service + ":\\s+build: !reset null"));
      assert.equal(run.network, "none");
    });
  });
}
