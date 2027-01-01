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
    service: "linux-musl",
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
    service: "windows-xwin",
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
    const stdin = args.includes("-") || args.includes("-i") ? fs.readFileSync(0, "utf8") : null;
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
    } else if (args.includes("config") && args.includes("--format")) {
      const external = env.NEXCAB_XWIN_CACHE || env.MOCK_CONFIG_XWIN_CACHE;
      console.log(JSON.stringify({
        services: { [args.at(-1)]: {
          image: "nexcab-mock:cache",
          network_mode: env.NEXCAB_NETWORK_MODE || env.MOCK_CONFIG_NETWORK_MODE || "bridge",
          environment: {
            NEXCAB_XWIN_EXTERNAL: external ? "1" : "",
            NEXCAB_UID: env.MOCK_UID || "",
            NEXCAB_GID: env.MOCK_GID || "",
            NEXCAB_RELEASE_CHANNEL: env.MOCK_CHANNEL || "dev",
          },
          volumes: [{ type: "bind", source: external || "default placeholder", target: "/sdk" }],
        } },
        volumes: { xwin: { name: "custom-project_xwin" } },
      }));
    } else if (args.includes("config") && args.includes("--hash")) {
      const service = args.at(-1);
      if (args.at(-2) !== service) throw new Error("hash requires the selected service twice");
      const mode = stdin === null ? "actual" : "override";
      if (env.MOCK_HASH_STAGE === mode && env.MOCK_HASH_EXIT) {
        process.exitCode = Number(env.MOCK_HASH_EXIT);
      } else if (env.MOCK_HASH_STAGE === mode && env.MOCK_HASH_OUTPUT !== undefined) {
        process.stdout.write(env.MOCK_HASH_OUTPUT);
      } else {
        let channel = env.MOCK_CHANNEL || "dev";
        let external = service === "windows-xwin" && Boolean(env.NEXCAB_XWIN_CACHE || env.MOCK_CONFIG_XWIN_CACHE);
        let network = env.NEXCAB_NETWORK_MODE || env.MOCK_CONFIG_NETWORK_MODE || "bridge";
        if (stdin !== null) {
          const prefix = "services:\\n  " + service + ":\\n    ";
          const overrides = {
            channel: "environment:\\n      NEXCAB_RELEASE_CHANNEL: dev\\n",
            external: 'environment:\\n      NEXCAB_XWIN_EXTERNAL: ""\\n',
            network: "network_mode: none\\n",
          };
          if (stdin === prefix + overrides.channel) channel = "dev";
          else if (stdin === prefix + overrides.external) external = false;
          else if (stdin === prefix + overrides.network) network = "none";
          else throw new Error("unexpected hash override");
        }
        const data = JSON.stringify({ channel, external, network, unrelated: env.MOCK_UNRELATED });
        console.log(service + " " + require("node:crypto").createHash("sha256").update(data).digest("hex"));
      }
    } else if (args.includes("config")) {
      console.log("nexcab-mock:cache");
    } else if (args[0] === "image") {
      process.exitCode = env.MOCK_MISSING_IMAGE ? 1 : 0;
    } else if (args[0] === "volume" && args[1] === "inspect") {
      process.exitCode = env.MOCK_MISSING_VOLUME ? 1 : 0;
    } else if (args[0] === "run" && args.includes("-i")) {
      const { stdout, stderr, status } = require("node:child_process").spawnSync(
        process.execPath, ["-e", args.at(-1)], { input: stdin, encoding: "utf8" });
      process.stdout.write(stdout);
      process.stderr.write(stderr);
      process.exitCode = status;
    } else if (args[0] === "run" && env.MOCK_INVALID_CACHE) {
      process.exitCode = 3;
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
    const args = options.flatMap((option) => Array.isArray(option)
      ? [shell.flag(option[0]), option[1]]
      : [shell.flag(option)]);
    const result = spawnSync(shell.executable, [...shell.launch, launcher, ...args], {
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
        NEXCAB_RELEASE_CHANNEL: "",
        ...env,
      },
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    const calls = fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
    return { ...result, calls };
  }

  return { invoke, root, entry, compose, common, sdk };
}

const powerShell = shells[1];
function cacheCheckArgs(root, cacheMount, uid = "", gid = "") {
  return [
    "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
    "-w", "/src", "-e", `NEXCAB_UID=${uid}`, "-e", `NEXCAB_GID=${gid}`,
    "--mount", `type=bind,source=${root},target=/src,readonly`, "--mount", cacheMount,
    "--entrypoint", "node", "nexcab-mock:cache", "-e",
    "process.exit(require('./scripts/build/docker/entry.js').checkSdk('/xwin-cache') ? 0 : 3)",
  ];
}

describe("PowerShell Windows SDK input", { skip: !powerShell.executable }, () => {
  test("requires an explicit Docker build to forward Microsoft license acceptance", (t) => {
    const { invoke, compose } = fixture(t, powerShell, { node: false });
    const license = "acceptMicrosoftLicense";
    const noExternal = { NEXCAB_XWIN_CACHE: "" };
    for (const args of [[license], ["native", license], ["docker", "check", license], ["docker", "offline", license]]) {
      const result = invoke(args, noExternal);
      assertStatus(result, 2);
      assert.match(result.stderr, /-AcceptMicrosoftLicense/);
      assert.deepEqual(result.calls, []);
    }
    const external = invoke(["docker", license]);
    assertStatus(external, 2);
    assert.match(external.stderr, /NEXCAB_XWIN_CACHE/);
    assert.deepEqual(external.calls, []);

    const accepted = invoke(["docker", license, "package"], noExternal);
    assertStatus(accepted, 0);
    assert.deepEqual(accepted.calls.at(-1).args, [
      "compose", "-f", compose, "run", "--rm", "-T", "--interactive=false", "--no-deps", "--build",
      "windows-xwin", "--accept-microsoft-license", "--package", "--crt", "static",
    ]);
    const reuse = invoke(["docker", "package"], noExternal);
    assertStatus(reuse, 0);
    assert.deepEqual(reuse.calls.at(-1).args, [
      "compose", "-f", compose, "run", "--rm", "-T", "--interactive=false", "--no-deps",
      "windows-xwin", "--package", "--crt", "static",
    ]);
  });

  test("checks the selected external bind without falling back to the Compose volume", (t) => {
    const { invoke, root, sdk } = fixture(t, powerShell, { node: false });
    const before = snapshot(root);
    const sdkBefore = snapshot(sdk);
    const externalMount = `type=bind,source=${sdk},target=/xwin-cache,readonly`;
    const missingLibraries = invoke(["docker", "check"], { MOCK_INVALID_CACHE: "1" });
    assertStatus(missingLibraries, 3);
    assert.match(missingLibraries.stderr, /SDK cache is incomplete/);
    assert.deepEqual(missingLibraries.calls.map((call) => call.args[0]), ["compose", "info", "compose", "image", "run"]);
    assert.deepEqual(missingLibraries.calls.at(-1).args, cacheCheckArgs(root, externalMount));

    const fromCompose = invoke(["docker", "check"], {
      NEXCAB_XWIN_CACHE: "", MOCK_CONFIG_XWIN_CACHE: sdk, MOCK_UID: "1200", MOCK_GID: "1300",
    });
    assertStatus(fromCompose, 0);
    assert.deepEqual(fromCompose.calls.map((call) => call.args[0]), ["compose", "info", "compose", "image", "run"]);
    assert.deepEqual(fromCompose.calls.at(-1).args, cacheCheckArgs(root, externalMount, "1200", "1300"));
    assert.deepEqual(snapshot(root), before);
    assert.deepEqual(snapshot(sdk), sdkBefore);

    fs.truncateSync(path.join(sdk, "xwin", "DONE"), 0);
    for (const options of [["docker", "check"], ["docker", "package"]]) {
      const result = invoke(options);
      assertStatus(result, 3);
      assert.match(result.stderr, /NEXCAB_XWIN_CACHE/);
      assert.deepEqual(result.calls.map((call) => call.args[0]), ["compose", "info"]);
    }
    assert.equal(fs.statSync(path.join(sdk, "xwin", "DONE")).size, 0);
  });

  test("checks an existing named volume in a read-only container and never starts a build", (t) => {
    const { invoke, root, compose } = fixture(t, powerShell, { node: false });
    const before = snapshot(root);
    const noExternal = { NEXCAB_XWIN_CACHE: "" };
    const args = ["docker", "check", "package"];
    for (const channel of ["candidate", "release"]) {
      const controlled = invoke(args, { ...noExternal, MOCK_CHANNEL: channel });
      assertStatus(controlled, 3);
      assert.match(controlled.stderr, /require the dev channel/);
      assert.deepEqual(controlled.calls.map((call) => call.args[0]), ["compose", "info", "compose"]);
    }
    const missingImage = invoke(args, { ...noExternal, MOCK_MISSING_IMAGE: "1" });
    assertStatus(missingImage, 3);
    assert.match(missingImage.stderr, /image is unavailable/);
    assert.deepEqual(missingImage.calls.map((call) => call.args[0]), ["compose", "info", "compose", "image"]);

    const missingVolume = invoke(args, { ...noExternal, MOCK_MISSING_VOLUME: "1" });
    assertStatus(missingVolume, 3);
    assert.match(missingVolume.stderr, /cache volume .* unavailable/);
    assert.deepEqual(missingVolume.calls.map((call) => call.args[0]), [
      "compose", "info", "compose", "image", "volume",
    ]);
    assert.deepEqual(missingVolume.calls.at(-1).args, ["volume", "inspect", "custom-project_xwin"]);

    for (const env of [noExternal, { ...noExternal, MOCK_INVALID_CACHE: "1" }]) {
      const result = invoke(args, env);
      assertStatus(result, env.MOCK_INVALID_CACHE ? 3 : 0);
      assert.deepEqual(result.calls[2].args, ["compose", "-f", compose, "config", "--format", "json", "windows-xwin"]);
      assert.deepEqual(result.calls[4].args, ["volume", "inspect", "custom-project_xwin"]);
      assert.deepEqual(result.calls.at(-1).args, cacheCheckArgs(root,
        "type=volume,source=custom-project_xwin,target=/xwin-cache,readonly,volume-nocopy"));
      assert.equal(result.calls.length, 6);
    }
    assert.deepEqual(snapshot(root), before);
  });
});

function assertStatus(result, expected) {
  assert.equal(result.status, expected, result.stdout + result.stderr);
}

function commands(result) {
  return result.calls.map((call) => call.command);
}

function assertWindowsConfigTrace(result, shell, compose, service, overrides, extra = []) {
  const base = ["compose", "-f", compose];
  const call = (args, stdin = null) => ({ command: "docker", args, stdin });
  const configs = shell === powerShell
    ? [call([...base, "config", "--format", "json", service])]
    : [
      call([...base, "config", "--hash", service, service]),
      ...overrides.map((override) => call([...base, "-f", "-", "config", "--hash", service, service],
        `services:\n  ${service}:\n    ${override}\n`)),
    ];
  assert.deepEqual(result.calls.map(({ command, args, stdin }) => ({ command, args, stdin })), [
    call(["compose", "version"]), call(["info", "--format", "{{.OSType}}"]), ...configs, ...extra.map((args) => call(args)),
  ]);
}

const devChannel = "environment:\n      NEXCAB_RELEASE_CHANNEL: dev";
const noExternalCache = 'environment:\n      NEXCAB_XWIN_EXTERNAL: ""';

function target(value) {
  return ["target", value];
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
      for (const args of [
        ["bogus"], ["check", "check"], ["native", "docker"], ["package", "debug"],
        ["target"], [target("bogus")], [target("linux-musl"), target("linux-musl")],
        ["docker", target("linux-gnu")], ["native", target("windows-gnu")],
        [target("linux-musl"), ["crt", "static"]], [target("windows-msvc"), ["crt", "bogus"]],
      ]) {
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

    test("preserves explicit targets through native checks and fallback", (t) => {
      const { invoke, entry } = fixture(t, shell);
      if (process.platform !== "win32") {
        const gnuArgs = ["package", target("linux-gnu")];
        const gnu = invoke(gnuArgs);
        assertStatus(gnu, 0);
        assert.deepEqual(gnu.calls.at(-1).args, [entry, "--package", "--target", "x86_64-unknown-linux-gnu"]);
        const unavailable = invoke(gnuArgs, { MOCK_PROBE: "3" });
        assertStatus(unavailable, 3);
        assert.deepEqual(commands(unavailable), ["node", "node"]);
      } else {
        const msvc = invoke(["native", "check", target("windows-msvc"), ["crt", "dynamic"]]);
        assertStatus(msvc, 0);
        assert.deepEqual(msvc.calls.at(-1).args, [
          entry, "--check", "--target", "x86_64-pc-windows-msvc", "--crt", "dynamic",
        ]);
      }
      const musl = invoke([target("linux-musl")], { MOCK_PROBE: "3" });
      assertStatus(musl, 0);
      assert.ok(musl.stdout.includes("x86_64-unknown-linux-musl"));
      assert.equal(musl.calls.at(-1).args.at(-1), "linux-musl");
      if (process.platform !== "win32") {
        assert.deepEqual(musl.calls[1].args, [entry, "--check", "--target", "x86_64-unknown-linux-musl"]);
      }
    });

    test("keeps Windows GNU and MSVC separate and forwards only relevant arguments", (t) => {
      const { invoke, compose, sdk } = fixture(t, shell);
      fs.truncateSync(path.join(sdk, "xwin", "DONE"), 0);
      const gnu = invoke(["docker", "package", target("windows-gnu")]);
      assertStatus(gnu, 0);
      assert.match(gnu.stdout, /x86_64-pc-windows-gnu/);
      assert.deepEqual(commands(gnu), Array(shell === powerShell ? 4 : 5).fill("docker"));
      assert.deepEqual(gnu.calls.at(-1).args, [
        "compose", "-f", compose, "run", "--rm", "-T", "--interactive=false", "--no-deps", "windows-gnu", "--package",
      ]);
      const checked = invoke(["docker", "check", target("windows-gnu")]);
      assertStatus(checked, 0);
      assertWindowsConfigTrace(checked, shell, compose, "windows-gnu", [devChannel], [
        ...(shell === powerShell ? [] : [["compose", "-f", compose, "config", "--images", "windows-gnu"]]),
        ["image", "inspect", "nexcab-mock:cache"],
      ]);
      const controlled = invoke(["docker", "check", target("windows-gnu")], { MOCK_CHANNEL: "candidate" });
      assertStatus(controlled, 3);
      assert.match(controlled.stderr, /require the dev channel/);
      assertWindowsConfigTrace(controlled, shell, compose, "windows-gnu", [devChannel]);
      const msvc = invoke(["docker", "package", target("windows-msvc"), ["crt", "dynamic"]], { NEXCAB_XWIN_CACHE: "" });
      assertStatus(msvc, 0);
      assert.match(msvc.stdout, /x86_64-pc-windows-msvc/);
      assert.deepEqual(msvc.calls.at(-1).args.slice(-4), ["windows-xwin", "--package", "--crt", "dynamic"]);
      const license = shell === powerShell ? "acceptMicrosoftLicense" : "accept-microsoft-license";
      const invalid = invoke(["docker", target("windows-gnu"), license]);
      assertStatus(invalid, 2);
      assert.deepEqual(invalid.calls, []);
    });

    test("rejects forbidden Compose settings before starting a Windows build", (t) => {
      const { invoke, compose, sdk } = fixture(t, shell);
      const license = shell === powerShell ? "acceptMicrosoftLicense" : "accept-microsoft-license";
      const env = { NEXCAB_XWIN_CACHE: "" };
      for (const windows of ["windows-gnu", "windows-msvc"]) {
        for (const channel of ["candidate", "release"]) {
          const result = invoke(["docker", target(windows)], { ...env, MOCK_CHANNEL: channel });
          assertStatus(result, 3);
          assert.match(result.stderr, /require the dev channel/);
          const service = windows === "windows-gnu" ? windows : "windows-xwin";
          assertWindowsConfigTrace(result, shell, compose, service, [devChannel]);
        }
      }
      for (const [key, value, conflict] of [
        ["MOCK_CONFIG_XWIN_CACHE", sdk, /NEXCAB_XWIN_CACHE/],
        ["MOCK_CONFIG_XWIN_CACHE", "\n" + sdk, /NEXCAB_XWIN_CACHE/],
        ["MOCK_CONFIG_NETWORK_MODE", "none", /NEXCAB_NETWORK_MODE/],
        ["NEXCAB_NETWORK_MODE", "none", /NEXCAB_NETWORK_MODE/],
      ]) {
        const result = invoke(["docker", target("windows-msvc"), license], { ...env, [key]: value });
        assertStatus(result, 2);
        assert.match(result.stderr, conflict);
        const overrides = [devChannel, noExternalCache];
        if (value === "none") overrides.push("network_mode: none");
        assertWindowsConfigTrace(result, shell, compose, "windows-xwin", overrides);
      }
      const reuse = invoke(["docker", target("windows-msvc")], {
        ...env, MOCK_CONFIG_XWIN_CACHE: sdk, MOCK_UNRELATED: "text\nNEXCAB_RELEASE_CHANNEL=release",
      });
      assertStatus(reuse, 0);
      assert.ok(reuse.calls.at(-1).args.includes("run"));
    });

    test("falls back after a missing-tool probe and relays the Docker exit code", (t) => {
      const { invoke, compose, common } = fixture(t, shell, { linked: true });
      const result = invoke(["debug"], { MOCK_PROBE: "3", MOCK_DOCKER_EXIT: "17" });
      assertStatus(result, 17);
      assert.match(result.stderr, /Checking Docker Compose/);
      assert.ok(result.stdout.includes(shell.target));
      assert.deepEqual(commands(result), ["node", "node", "docker", "docker", "docker",
        ...(shell === powerShell ? ["docker"] : [])]);
      const run = result.calls.at(-1);
      assert.deepEqual(run.args, [
        "compose", "-f", compose, "run", "--rm", "-T", "--interactive=false", "--no-deps",
        shell.service, "--debug", ...(shell === powerShell ? ["--crt", "static"] : []),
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
      const { invoke, root, compose, common, sdk } = fixture(t, shell, { node: false, linked: true });
      const before = snapshot(root);
      const result = invoke(["check"]);
      assertStatus(result, 0);
      assert.ok(result.stdout.includes(path.join(root, "target", "container", shell.service)));
      if (shell === powerShell) {
        assert.deepEqual(commands(result), ["docker", "docker", "docker", "docker", "docker"]);
        assert.deepEqual(result.calls[2].args, ["compose", "-f", compose, "config", "--format", "json", "windows-xwin"]);
        assert.deepEqual(result.calls[4].args, cacheCheckArgs(root, `type=bind,source=${sdk},target=/xwin-cache,readonly`));
      } else {
        assert.deepEqual(commands(result), ["docker", "docker", "docker", "docker"]);
        assert.deepEqual(result.calls[2].args, ["compose", "-f", compose, "config", "--images", shell.service]);
      }
      assert.deepEqual(result.calls[3].args, ["image", "inspect", "nexcab-mock:cache"]);
      assert.equal(result.calls[2].common, common);
      assert.deepEqual(snapshot(root), before);
    });

    test("requires the Docker CLI and a reachable Linux daemon", (t) => {
      const withoutDocker = fixture(t, shell, { node: false, docker: false });
      const missing = withoutDocker.invoke(["check"]);
      assertStatus(missing, 3);
      assert.match(missing.stderr, /Install Docker with Compose or use a native toolchain for your target/);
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
        "--no-deps", "--pull", "never", shell.service, "--offline", "--package", ...(shell === powerShell ? ["--crt", "static"] : []),
      ]);
      assert.match(run.stdin, new RegExp("services:\\s+" + shell.service + ":\\s+build: !reset null"));
      assert.equal(run.network, "none");
    });
  });
}

test("Bash routes offline Rust verification through the cached Linux verification image", { skip: !shells[0].executable }, (t) => {
  const { invoke, compose } = fixture(t, shells[0], { node: false });
  const verify = ["verify", "rust"];
  const args = ["docker", target("linux-musl"), verify, "offline"];
  const missing = invoke(args, { MOCK_MISSING_IMAGE: "1" });
  assertStatus(missing, 3);
  assert.match(missing.stderr, /image is unavailable.*linux-verify/);
  assert.ok(!missing.calls.some((call) => call.args.includes("run")));

  const result = invoke(args, { MOCK_DOCKER_EXIT: "19" });
  assertStatus(result, 19);
  const run = result.calls.at(-1);
  assert.deepEqual(run.args, [
    "compose", "-f", compose, "-f", "-", "run", "--rm", "-T", "--interactive=false",
    "--no-deps", "--pull", "never", "linux-verify", "--offline", "--verify", "rust",
  ]);
  assert.match(run.stdin, /linux-verify:\s+build: !reset null/);
  assert.equal(run.network, "none");
  const cross = invoke(["docker", target("windows-gnu"), verify]);
  assertStatus(cross, 2);
  assert.deepEqual(cross.calls, []);
});

describe("Bash Windows SDK input", { skip: !shells[0].executable }, () => {
  test("rejects failed and malformed Compose hashes before starting a container", (t) => {
    const { invoke, compose } = fixture(t, shells[0], { node: false });
    const args = ["docker", target("windows-gnu")];
    const hash = "0".repeat(64);
    for (const stage of ["actual", "override"]) {
      const overrides = stage === "actual" ? [] : [devChannel];
      for (const output of ["", "windows-gnu invalid\n", `windows-xwin ${hash}\n`, `windows-gnu ${hash}\n\n`]) {
        const result = invoke(args, { MOCK_HASH_STAGE: stage, MOCK_HASH_OUTPUT: output });
        assertStatus(result, 3);
        assert.match(result.stderr, /Unexpected Compose config hash/);
        assertWindowsConfigTrace(result, shells[0], compose, "windows-gnu", overrides);
      }
      const failure = invoke(args, { MOCK_HASH_STAGE: stage, MOCK_HASH_EXIT: "27" });
      assertStatus(failure, 27);
      assertWindowsConfigTrace(failure, shells[0], compose, "windows-gnu", overrides);
    }
  });

  test("checks the resolved cache with the build identity and never builds in preflight", (t) => {
    const { invoke, root, sdk } = fixture(t, shells[0], { node: false });
    const args = ["docker", target("windows-msvc"), "check"];
    const before = snapshot(root);
    const external = invoke(args, { MOCK_UID: "1200", MOCK_GID: "1300" });
    assertStatus(external, 0);
    const [metadata, probe] = external.calls.filter(({ args }) => args[0] === "run");
    for (const call of [metadata, probe]) {
      assert.ok(call.args.includes("--read-only"));
      assert.equal(call.args[call.args.indexOf("--network") + 1], "none");
      assert.equal(call.args[call.args.indexOf("--pull") + 1], "never");
    }
    assert.ok(!metadata.args.includes("--mount"));
    assert.deepEqual(probe.args, cacheCheckArgs(root, `type=bind,source=${sdk},target=/xwin-cache,readonly`, "1200", "1300"));
    const commaCache = sdk + ", prepared";
    fs.cpSync(sdk, commaCache, { recursive: true });
    const comma = invoke(args, { NEXCAB_XWIN_CACHE: commaCache });
    assertStatus(comma, 0);
    assert.deepEqual(comma.calls.at(-1).args, cacheCheckArgs(root,
      `type=bind,"source=${commaCache}",target=/xwin-cache,readonly`));
    const named = invoke(args, { NEXCAB_XWIN_CACHE: "" });
    assertStatus(named, 0);
    assert.deepEqual(named.calls.at(-2).args, ["volume", "inspect", "custom-project_xwin"]);
    assert.deepEqual(named.calls.at(-1).args, cacheCheckArgs(root,
      "type=volume,source=custom-project_xwin,target=/xwin-cache,readonly,volume-nocopy"));
    const missing = invoke(args, { NEXCAB_XWIN_CACHE: "", MOCK_MISSING_VOLUME: "1" });
    assertStatus(missing, 3);
    assert.equal(missing.calls.at(-1).args[0], "volume");
    assert.deepEqual(snapshot(root), before);
  });

  test("rejects acceptance outside an explicit online xwin build", (t) => {
    const { invoke } = fixture(t, shells[0], { node: false });
    const accept = "accept-microsoft-license";
    const msvc = target("windows-msvc");
    for (const args of [[accept], ["docker", accept], ["docker", msvc, "check", accept], ["docker", msvc, "offline", accept]]) {
      const result = invoke(args, { NEXCAB_XWIN_CACHE: "" });
      assertStatus(result, 2);
      assert.deepEqual(result.calls, []);
    }
    const external = invoke(["docker", msvc, accept]);
    assertStatus(external, 2);
    assert.deepEqual(external.calls, []);
    const allowed = invoke(["docker", msvc, accept], { NEXCAB_XWIN_CACHE: "" });
    assertStatus(allowed, 0);
    assert.deepEqual(allowed.calls.at(-1).args.slice(-5),
      ["--build", "windows-xwin", "--accept-microsoft-license", "--crt", "static"]);
  });
});
