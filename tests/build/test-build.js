"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { createRequire, wrap } = require("node:module");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const ROOT = path.resolve(__dirname, "../..");
const SCRIPT = path.join(ROOT, "scripts", "build", "build.js");
const SOURCE = fs.readFileSync(SCRIPT, "utf8").replace(/^#![^\n]*\n/, "");
const MINGW = "x86_64-pc-windows-gnu";
const GNU = "x86_64-unknown-linux-gnu";
const MUSL = "x86_64-unknown-linux-musl";
const MSVC = "x86_64-pc-windows-msvc";
const HEAD = "a".repeat(40);
const TREE = "b".repeat(40);
const LIBDIR = path.join(ROOT, "fake rust libraries");
const SDK = path.join(ROOT, "fake offline SDK");
const VS = path.join(ROOT, "fake Visual Studio", "14.44.35207");
const NATIVE_SDK = path.join(ROOT, "fake Windows SDK");
const SDK_VERSION = "10.0.26100.0";
const MSVC_BIN = path.join(VS, "bin", "Hostx64", "x64");
const BINARIES = ["nexcab", "nexcabd"];
const MUSL_LIBRARIES = {
  "/usr/lib/libc.a": "35ca98213a94cd3cb48d303ddfc6a784692fdcfc6c4eddf9823e7983f2b01cc8",
  "/runtime/rust-link/libunwind.a": "18ad5e6b1b383da0f07b64e94f68f20021412490d38835e99268569a03c7f449",
};
const SDK_FILES = [
  "sdk/include/um/windows.h", "sdk/include/shared/minwindef.h", "sdk/include/ucrt/stdio.h", "crt/include/vcruntime.h",
  "sdk/lib/um/x86_64/kernel32.lib", "sdk/lib/ucrt/x86_64/libucrt.lib",
  "crt/lib/x86_64/libcmt.lib", "crt/lib/x86_64/vcruntime.lib", "crt/lib/x86_64/libvcruntime.lib",
];

function fixture(settings = {}) {
  const events = [];
  const logs = [];
  const host = settings.host ?? GNU;
  const platform = settings.platform ?? "linux";
  const pinned = host === MUSL ? "1.100.1" : "1.100.0";
  const reply = (stdout = "", status = 0, stderr = "") => ({ stdout, status, stderr });
  const prepared = { root: null, offline: null };
  const fakeProcess = {
    argv: [process.execPath, SCRIPT, ...(settings.argv ?? [])],
    arch: "x64",
    platform,
    versions: process.versions,
    version: process.version,
    env: {
      ...(host === MUSL ? { RUSTFLAGS: "-Clink-self-contained=no -Lnative=/runtime/rust-link" } : {}),
      ...(platform === "win32" ? { Path: MSVC_BIN, VCToolsInstallDir: VS, WindowsSdkDir: NATIVE_SDK, WindowsSDKVersion: `${SDK_VERSION}\\` } : {}),
      ...settings.env,
    },
    cwd: () => path.dirname(ROOT),
    execPath: process.execPath,
  };
  let setExit;
  const exit = new Promise((resolve) => { setExit = resolve; });
  Object.defineProperty(fakeProcess, "exitCode", { set: setExit });

  const fakeChildProcess = { spawnSync(command, args, options) {
    events.push({ command, args, options });
    const special = settings.command?.(command, args, options);
    if (special !== undefined) return special;
    if (command === "rustc" && args[0] === "-vV") {
      return reply(`rustc ${settings.rust ?? pinned} (rust-id 2026-12-01)\nhost: ${host}\n`);
    }
    if (command === "rustc" && args[0] === "--print") return reply(`${LIBDIR}\n`);
    if (command === "git" && args[0] === "ls-files") return reply(settings.masked || "H Cargo.toml\0");
    if (command === "tar" && args[0] === "-tzf") {
      assert.equal(require("node:zlib").gunzipSync(options.input).length, 1024);
      return settings.noGzip ? reply("", 2, "tar (child): gzip: Cannot exec: No such file or directory") : reply();
    }
    if (command === "apk" && args.join(" ") === "--no-network list --installed gcc") return reply(`${settings.gcc ?? "gcc-15.2.0-r9"} x86_64 {gcc} [installed]\n`);
    if (command === "cc" && args[0] === "-dumpfullversion") return reply(`${settings.cc ?? "15.2.0"}\n`);
    if (command === "cargo" && args[0] === "xwin" && args[1] === "--version") return reply("cargo-xwin-xwin 0.23.1\n");
    if (command === "cargo" && args[0] === "--version") return reply(`cargo ${pinned} (cargo-id 2026-12-01)\n`);
    if (command === "git" && args[0] === "rev-parse") {
      switch (args.at(-1)) {
        case "--show-toplevel":
          return settings.noGit ? reply("", 128, "fatal: not a git repository\n") : reply(`${ROOT}\n`);
        case "HEAD": return reply(`${HEAD}\n`);
        case "HEAD^{tree}": return reply(`${TREE}\n`);
        case "--is-shallow-repository": return reply(settings.shallow ? "true\n" : "false\n");
        default: assert.fail(`unexpected git argument: ${args.at(-1)}`);
      }
    }
    if (command === "git" && args[0] === "status") return reply(settings.dirty ? "?? new-file\n" : "");
    if (command === "cargo" && args[0] === "metadata") {
      assert.equal(prepared.root, ROOT);
      return reply(JSON.stringify({
        workspace_members: ["D", "C"],
        packages: [{ id: "D", name: "nexcab-daemon", version: settings.version ?? "0.1.0" }, { id: "C", name: "nexcab-cli", version: settings.version ?? "0.1.0" }],
      }));
    }
    if (command === "cargo" && args.includes("build")) {
      assert.equal(prepared.root, ROOT);
      const target = args[args.indexOf("--target") + 1];
      const profile = args.includes("--release") ? "release" : "debug";
      const suffix = target === MSVC || target === MINGW ? ".exe" : "";
      return reply(BINARIES.filter((name) => name !== settings.omitArtifact).map((name) => JSON.stringify({
        reason: "compiler-artifact",
        target: { name, kind: ["bin"] },
        executable: path.join(options.env.CARGO_TARGET_DIR, target, profile, `${name}${suffix}`),
        fresh: true,
      })).join("\n"));
    }
    if (command === process.execPath && args[0]?.endsWith("package.js")) return reply();
    const name = path.basename(command).replace(/\.exe$/, "");
    if (BINARIES.includes(name)) {
      const source = settings.noGit ? "unknown" : `${HEAD.slice(0, 12)}${settings.dirty ? ".dirty" : ""}`;
      const version = settings.env?.NEXCAB_RELEASE_CHANNEL === "release" ? "0.1.0" : `0.1.0+dev.${source}`;
      return reply(`${name} ${settings.binaryVersion ?? version}\n`);
    }
    if (command.startsWith("x86_64-w64-mingw32-") && args[0] === "--version") return reply("MinGW fixture");
    if (args[0] === "--version" && ["git", "tar", "cmake", "cc", "readelf", "clang", "clang-cl", "lld-link", "llvm-readobj"].includes(command)) {
      return reply(`${command} fixture version\n`);
    }
    assert.fail(`unexpected command: ${command} ${args.join(" ")}`);
  } };
  const fakeFs = {
    realpathSync: fs.realpathSync,
    constants: fs.constants,
    accessSync(file, mode) {
      assert.equal(mode, fs.constants.R_OK);
      if (file === settings.unreadable) throw Object.assign(new Error("cannot read input"), { code: "EACCES" });
    },
    readFileSync(file) {
      if (file === "/etc/alpine-release") return `${settings.alpine ?? "3.25.1"}\n`;
      if (Object.hasOwn(MUSL_LIBRARIES, file)) return Buffer.from(file);
      if (file === path.join(SDK, "xwin", "DONE")) {
        return "x86_64 aarch64\nWin11SDK_10.0.26100_libs_x86_64.msi\nMicrosoft.VC.14.44.17.14.CRT.x64.Desktop.base.vsix\n";
      }
      assert.fail(`unexpected file read: ${file}`);
    },
    lstatSync(file, options) {
      if (file === path.join(SDK, "xwin")) return { isDirectory: () => settings.sdk !== false };
      return fakeFs.statSync(file, options);
    },
    statSync(file) {
      const sdkFiles = ["DONE", ...SDK_FILES].map((name) => path.join(SDK, "xwin", name));
      const nativeFiles = [
        ...["cl.exe", "link.exe", "dumpbin.exe"].map((name) => path.join(MSVC_BIN, name)),
        path.join(VS, "lib", "x64", "libcmt.lib"),
        path.join(NATIVE_SDK, "Include", SDK_VERSION, "um", "Windows.h"),
        path.join(NATIVE_SDK, "Lib", SDK_VERSION, "um", "x64", "Kernel32.Lib"),
        path.join(NATIVE_SDK, "Lib", SDK_VERSION, "ucrt", "x64", "libucrt.lib"),
      ];
      const isFile = (settings.sdk !== false && sdkFiles.includes(file)) ||
        (platform === "win32" && nativeFiles.includes(file) && file !== settings.nativeMissing) ||
        (host === MUSL && (file === "/etc/alpine-release" || Object.hasOwn(MUSL_LIBRARIES, file)));
      const isDirectory = file === LIBDIR;
      if (isFile || isDirectory) return { isFile: () => isFile, isDirectory: () => isDirectory, size: 1 };
      throw Object.assign(new Error(`fixture file does not exist: ${file}`), { code: "ENOENT" });
    },
    readdirSync(file) {
      assert.equal(file, LIBDIR);
      return settings.noWindowsStd ? [] : ["libstd-0112233.rlib"];
    },
  };
  const nativeRequire = createRequire(SCRIPT);
  const buildModule = { exports: {} };
  function load(name) {
    if (name === "node:child_process") return fakeChildProcess;
    if (name === "node:crypto") return { createHash: () => ({ update: (bytes) => ({
      digest: () => settings.badLibrary === bytes.toString() ? "wrong" : MUSL_LIBRARIES[bytes.toString()],
    }) }) };
    if (name === "node:fs") return fakeFs;
    if (name === "./prepare-russh.js") return { async prepare(root, options) {
      events.push({ command: "prepare", args: [root, options] });
      if (settings.prepareFailure) throw new Error(settings.prepareFailure);
      prepared.root = root;
      prepared.offline = options.offline;
    } };
    if (name === "./inspect.js") return { inspectBinary(file, options) {
      events.push({ command: "inspect", args: [file, options] });
      if (settings.inspectFailure) throw new Error(settings.inspectFailure);
    } };
    return nativeRequire(name);
  }
  load.resolve = (name) => {
    if (settings.noNpm) throw Object.assign(new Error(name), { code: "MODULE_NOT_FOUND" });
    return name;
  };
  if (settings.argv) load.main = buildModule;

  const evaluate = vm.runInThisContext(
    `(function (process, console) { return ${wrap(SOURCE)}; })`,
    { filename: SCRIPT },
  );
  const record = (message) => logs.push(message);
  evaluate(fakeProcess, { log: record, error: record })(buildModule.exports, load, buildModule, SCRIPT, path.dirname(SCRIPT));
  return { ...buildModule.exports, events, logs, exit, prepared };
}

const missingTool = () => ({ error: Object.assign(new Error("missing program"), { code: "ENOENT" }), status: null });

test("preflight checks versions and tar capability without preparing the workspace", () => {
  const context = fixture({ noNpm: true });
  assert.deepEqual(context.probe({ offline: true }), { ok: true, missing: [], target: GNU, platform: "linux", cross: false, crt: null });
  assert.ok(context.events.every(({ args, options }) => {
    return ["--version", "-vV", "-tzf"].includes(args[0]) && options.env.RUSTUP_AUTO_INSTALL === "0" &&
      options.env.CARGO_NET_OFFLINE === "true" && options.cwd === ROOT;
  }));
  assert.equal(context.prepared.root, null);
});

test("preflight recognizes missing tools, absent rustup toolchains, and exact version mismatches", () => {
  const context = fixture({ command(command) {
    if (command === "git") return missingTool();
    if (command === "rustc") return { status: 1, stderr: "error: toolchain '1.100.0' is not installed\n" };
    return undefined;
  } });
  assert.deepEqual(context.probe().missing.map((message) => message.split(" ").slice(0, 3).join(" ")),
    ["rustc is unavailable", "git is unavailable"]);
  assert.match(fixture({ rust: "1.100.1" }).probe().missing.join("\n"), /rustc 1\.100\.0 is required/);
});

test("preflight propagates an unexpected tool failure", () => {
  const context = fixture({ command(command) {
    if (command === "cc") return { status: 3, stderr: "compiler configuration failure" };
    return undefined;
  } });
  assert.throws(() => context.probe(), /compiler configuration failure/);
});

test("default Linux packaging requires the pinned musl host and explicit GNU stays in dev", () => {
  assert.equal(fixture({ host: MUSL }).probe().target, MUSL);
  assert.match(fixture().probe({ package: true }).missing.join("\n"), /native Alpine musl toolchain/);
  assert.deepEqual(fixture({ host: MUSL }).probe({ package: true }), { ok: true, missing: [], target: MUSL, platform: "linux", cross: false, crt: null });
  assert.equal(fixture().probe({ package: true, target: GNU }).ok, true);
});

test("Linux packaging verifies the pinned libc, unwinder, distribution, compiler, and flags", () => {
  assert.throws(() => fixture({ host: MUSL, badLibrary: "/usr/lib/libc.a" }).probe({ package: true }), /wrong digest/);
  assert.match(fixture({ host: MUSL, alpine: "3.25.0" }).probe({ package: true }).missing.join("\n"), /Alpine 3\.25\.1/);
  assert.match(fixture({ host: MUSL, gcc: "gcc-15.2.0-r8" }).probe({ package: true }).missing.join("\n"), /GCC 15\.2\.0-r9/);
  assert.match(fixture({ host: MUSL, cc: "14.2.0" }).probe({ package: true }).missing.join("\n"), /GCC 15\.2\.0-r9/);
  assert.throws(() => fixture({ host: MUSL, env: { RUSTFLAGS: "-C opt-level=1" } }).probe({ package: true }), /pinned musl linker flags/);
});

test("CLI distinguishes usage, missing tools, missing packaging dependencies, and unexpected failures", async () => {
  const usage = fixture({ argv: ["--debug", "--package"] });
  assert.equal(await usage.exit, 2);
  assert.deepEqual(usage.events, []);
  const missingNpm = fixture({ host: MUSL, noNpm: true, argv: ["--check", "--package"] });
  assert.equal(await missingNpm.exit, 1);
  assert.match(missingNpm.logs[0], /npm ci --ignore-scripts/);
  const unavailable = fixture({ noNpm: true, argv: ["--check", "--package"] });
  assert.equal(await unavailable.exit, 3);
  const broken = fixture({ argv: ["--check"], command: (tool) =>
    tool === "cc" ? { status: 3, stderr: "bad configuration" } : undefined });
  assert.equal(await broken.exit, 1);
});

test("packaging CLI forwards the resolved target and options to the packager", async () => {
  const context = fixture({ argv: ["--package", "--offline", "--out", "directory with spaces"] });
  assert.equal(await context.exit, 0);
  assert.equal(context.events.length, 1);
  assert.deepEqual(context.events[0].args.slice(1), ["--platform", "linux", "--target", MUSL, "--offline", "--out", "directory with spaces"]);
  assert.equal(context.events[0].options.cwd, path.dirname(ROOT));
});

test("build prepares before Cargo workspace/build calls and inspects both artifacts before reading versions", async () => {
  const context = fixture({ dirty: true, noNpm: true, env: { CARGO_TARGET_DIR: "isolated work" } });
  const result = await context.build({ offline: true, debug: true });
  assert.equal(result.target, GNU);
  assert.equal(result.platform, "linux");
  assert.deepEqual(result.metadata, { version: "0.1.0", members: ["nexcab-cli", "nexcab-daemon"] });
  assert.deepEqual(result.toolchain, { rustc: "rustc 1.100.0 (rust-id 2026-12-01)", cargo: "cargo 1.100.0 (cargo-id 2026-12-01)" });
  assert.deepEqual(result.git, { head: HEAD, tree: TREE, dirty: true });
  assert.ok(path.isAbsolute(result.binaries.nexcab));
  assert.match(result.binaries.nexcab, /dev-aaaaaaaaaaaa-dirty/);
  assert.equal(result.versions.nexcabd, "nexcabd 0.1.0+dev.aaaaaaaaaaaa.dirty");
  assert.match(result.buildArgs, /^cargo build --locked --bins --target x86_64-unknown-linux-gnu --offline\b/);
  const relevant = context.events.filter(({ command, args }) => (command === "cargo" && args[0] !== "--version") ||
    ["prepare", "inspect", ...Object.values(result.binaries)].includes(command));
  assert.deepEqual(relevant.map(({ command }) => command), ["prepare", "cargo", "cargo", "inspect", "inspect", result.binaries.nexcab, result.binaries.nexcabd]);
  assert.equal(context.prepared.offline, true);
});

test("prepare, compilation, and artifact failures never become successful cached builds", async () => {
  const prepareFailure = fixture({ prepareFailure: "archive checksum mismatch" });
  await assert.rejects(prepareFailure.build({ offline: true }), /archive checksum mismatch/);
  assert.ok(!prepareFailure.events.some(({ command, args }) => command === "cargo" && args[0] !== "--version"));
  const buildFailure = fixture({ command: (tool, args) =>
    tool === "cargo" && args[0] === "build" ? { status: 101, stderr: "dependency unavailable" } : undefined });
  await assert.rejects(buildFailure.build(), /exit 101/);
  await assert.rejects(fixture({ omitArtifact: "nexcabd" }).build(), /did not report the current nexcabd/);
  const rejectedBinary = fixture({ inspectFailure: "bad ELF" });
  await assert.rejects(rejectedBinary.build(), /bad ELF/);
  assert.ok(!rejectedBinary.events.some(({ command }) => path.isAbsolute(command)));
  await assert.rejects(fixture({ binaryVersion: "wrong" }).build(), /unexpected version/);
});

test("Windows GNU takes the MinGW toolchain without Xwin, Microsoft flags or runtime execution", async () => {
  const context = fixture({ sdk: false });
  const result = await context.build({ package: true, target: MINGW, offline: true });
  assert.equal(result.platform, "windows");
  assert.equal(result.crt, null);
  assert.equal(result.cross, true);
  assert.match(result.binaries.nexcab, /nexcab\.exe$/);
  assert.ok(!context.events.some(({ command, args }) => command.endsWith(".exe") || args.includes("xwin")));
  const invocation = context.events.find(({ command, args }) => command === "cargo" && args[0] === "build");
  assert.doesNotMatch(invocation.options.env.CARGO_ENCODED_RUSTFLAGS, /crt-static|Brepro|DEBUG:NONE/);
  const missing = fixture({ noWindowsStd: true, command: tool => tool.endsWith("mingw32-gcc") ?
    { error: { code: "ENOENT" } } : undefined }).probe({ target: MINGW }).missing;
  assert.match(missing.join("\n"), /windows-gnu/);
  assert.match(missing.join("\n"), /mingw32-gcc/);
  const forwarded = fixture({ argv: ["--package", "--target", MINGW] });
  assert.equal(await forwarded.exit, 0);
  assert.deepEqual(forwarded.events[0].args.slice(1), ["--platform", "windows", "--target", MINGW]);
});

test("only MSVC accepts a CRT selection, with separate dynamic outputs", async () => {
  for (const target of [GNU, MUSL, MINGW]) {
    assert.throws(() => fixture().probe({ target, crt: "static" }), /requires a Windows MSVC target/);
  }
  const cross = fixture({ env: { XWIN_CACHE_DIR: SDK } });
  const result = await cross.build({ package: true, target: MSVC, crt: "dynamic" });
  assert.equal(result.crt, "dynamic");
  assert.match(result.binaries.nexcabd, /-dynamic/);
  const command = cross.events.find(({ command, args }) => command === "cargo" && args[1] === "build");
  assert.match(command.options.env.CARGO_ENCODED_RUSTFLAGS, /target-feature=-crt-static/);
  const forwarded = fixture({ argv: ["--package", "--target", MSVC, "--crt", "dynamic"] });
  assert.equal(await forwarded.exit, 0);
  assert.deepEqual(forwarded.events[0].args.slice(1), ["--platform", "windows", "--target", MSVC, "--crt", "dynamic"]);
  assert.throws(() => cross.windowsBuildEnvironment({ RUSTFLAGS: "-Ctarget-feature=+sse2,+crt-static" }, "dynamic"), /conflict/);
  for (const channel of ["candidate", "release"]) {
    const controlled = fixture({ env: { NEXCAB_RELEASE_CHANNEL: channel } });
    for (const options of [{ target: GNU }, { target: MINGW }, { target: MSVC, crt: "dynamic" }]) {
      assert.throws(() => controlled.probe(options), /require the dev channel/);
    }
    assert.deepEqual(controlled.events, []);
  }
});

test("Windows cross-build uses the offline cache, sets static CRT flags, and never executes a PE", async () => {
  const context = fixture({ env: { XWIN_CACHE_DIR: SDK, RUSTFLAGS: "-C opt-level=1" } });
  assert.equal(context.hasXwinCache(SDK), true);
  const unreadable = path.join(SDK, "xwin/crt/include/vcruntime.h");
  assert.equal(fixture({ unreadable }).hasXwinCache(SDK), false);
  const result = await context.build({ target: MSVC, offline: true, package: true });
  assert.equal(result.cross, true);
  assert.deepEqual(result.versions, { nexcab: null, nexcabd: null });
  assert.ok(!context.events.some(({ command }) => command.endsWith(".exe")));
  const invocation = context.events.find(({ command, args }) => command === "cargo" && args[1] === "build");
  assert.equal(invocation.options.env.XWIN_HTTP_RETRIES, "0");
  for (const arg of ["target-feature=+crt-static", "link-arg=/Brepro", "strip=debuginfo", "link-arg=/DEBUG:NONE"]) {
    assert.ok(invocation.options.env.CARGO_ENCODED_RUSTFLAGS.split("\x1f").includes(arg));
  }
  assert.deepEqual(context.events.find(({ command }) => command === "inspect").args[1],
    { platform: "windows", target: MSVC, cross: true, crt: "static", staticLinux: false });
  const missing = fixture({ env: { XWIN_CACHE_DIR: SDK }, sdk: false, noWindowsStd: true }).probe({ target: MSVC });
  assert.match(missing.missing.join("\n"), /offline SDK cache/);
  assert.match(missing.missing.join("\n"), /standard library/);
  await assert.rejects(fixture({ env: { NEXCAB_RELEASE_CHANNEL: "release" } }).build({ target: MSVC }), /require the dev channel/);
});

test("native Windows validates the x64 developer tools and applies the optimized reproducibility flags", async () => {
  const context = fixture({ platform: "win32", host: MSVC, env: { CARGO_ENCODED_RUSTFLAGS: "-C\x1flink-arg=/Brepro" } });
  assert.deepEqual(context.probe(), { ok: true, missing: [], target: MSVC, platform: "windows", cross: false, crt: "dynamic" });
  const result = await context.build();
  assert.match(result.binaries.nexcab, /nexcab\.exe$/);
  assert.equal(result.versions.nexcab, "nexcab 0.1.0+dev.aaaaaaaaaaaa");
  const command = context.events.find(({ command, args }) => command === "cargo" && args[0] === "build");
  const flags = command.options.env.CARGO_ENCODED_RUSTFLAGS.split("\x1f");
  assert.equal(flags.filter((flag) => flag === "link-arg=/Brepro").length, 1);
  assert.ok(flags.includes("link-arg=/DEBUG:NONE"));
  assert.ok(flags.includes("target-feature=-crt-static"));
  assert.equal(context.probe({ package: true }).crt, "static");
  const missing = fixture({ platform: "win32", host: MSVC, nativeMissing: path.join(MSVC_BIN, "dumpbin.exe") });
  assert.match(missing.probe().missing.join("\n"), /x64 MSVC tools/);
});

test("non-dev builds require a full clean checkout and workspace reads reuse preparation", async () => {
  for (const source of [{ dirty: true }, { shallow: true }, { noGit: true }]) {
    const context = fixture({ ...source, host: MUSL, env: { NEXCAB_RELEASE_CHANNEL: "release" } });
    await assert.rejects(context.build(), /requires a clean, full Git checkout/);
    assert.equal(context.prepared.root, null);
  }
  const context = fixture({ noGit: true });
  assert.deepEqual(context.getSource(), { channel: "dev", git: { head: "unknown", tree: "unknown", dirty: null } });
  assert.deepEqual(await context.parseWorkspace({ offline: true }), { version: "0.1.0", members: ["nexcab-cli", "nexcab-daemon"] });
  assert.equal(context.prepared.offline, true);
});

test("controlled builds reject compiler overrides and unrelated flags before invoking tools", () => {
  for (const env of [{ RUSTC_WRAPPER: "wrapper" }, { CARGO_PROFILE_RELEASE_LTO: "fat" }, { RUSTFLAGS: "-C prefer-dynamic" }]) {
    const context = fixture({ env: { ...env, NEXCAB_RELEASE_CHANNEL: "release" } });
    assert.throws(() => context.probe(), /controlled builds/);
    assert.deepEqual(context.events, []);
  }
});

test("Windows environment preserves preexisting encoded flags when appending static CRT", () => {
  const env = { CARGO_ENCODED_RUSTFLAGS: "--remap-path-prefix=path with spaces=/src", RUSTFLAGS: "-C opt-level=1" };
  const configured = fixture().windowsBuildEnvironment(env);
  assert.deepEqual(configured.CARGO_ENCODED_RUSTFLAGS.split("\x1f"), [env.CARGO_ENCODED_RUSTFLAGS, "-C", "target-feature=+crt-static"]);
  assert.equal(configured.RUSTFLAGS, env.RUSTFLAGS);
});

test("preflight detects a missing gzip helper without extracting an archive", () => {
  assert.match(fixture({ noGzip: true }).probe().missing.join("\n"), /tar requires gzip/);
});

test("controlled builds reject sparse checkouts, source masks and candidate zero", async () => {
  for (const masked of ["S docs/file\0", "h Cargo.toml\0"]) {
    const context = fixture({ masked, host: MUSL, env: { NEXCAB_RELEASE_CHANNEL: "release" } });
    await assert.rejects(context.build(), /sparse or assume-unchanged/);
  }
  const zero = fixture({ host: MUSL, version: "0.1.0-rc.0", env: { NEXCAB_RELEASE_CHANNEL: "candidate" } });
  await assert.rejects(zero.build(), /candidate cannot use product version/);
});

test("controlled Windows preflight pins the documented VC tools and SDK", () => {
  const options = { platform: "win32", host: MSVC };
  const controlled = { NEXCAB_RELEASE_CHANNEL: "release" };
  assert.equal(fixture({ ...options, env: controlled }).probe({ package: true }).ok, true);
  for (const mismatch of [{ VCToolsVersion: "14.43" }, { WindowsSDKVersion: "10.0.22621.0" }]) {
    assert.throws(() => fixture({ ...options, env: { ...controlled, ...mismatch } }).probe(), /14\.44\.35207 and SDK/);
  }
});
