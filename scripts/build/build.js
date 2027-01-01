#!/usr/bin/env node
"use strict";

const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { parseArgs } = require("node:util");
const { gzipSync } = require("node:zlib");
const { prepare } = require("./prepare-russh.js");

const ROOT = path.resolve(__dirname, "../..");
const GNU = "x86_64-unknown-linux-gnu";
const MUSL = "x86_64-unknown-linux-musl";
const MSVC = "x86_64-pc-windows-msvc";
const MINGW = "x86_64-pc-windows-gnu";
const TARGETS = new Set([GNU, MUSL, MSVC, MINGW]);
const isWindows = target => target === MSVC || target === MINGW;
const BINARIES = ["nexcab", "nexcabd"];
const PACKAGING_DEPS = ["buffer-crc32", "fflate", "jsonc-parser", "smol-toml", "tar", "yauzl"];
const INSTALL_DEPS = "npm ci --ignore-scripts --no-audit --no-fund";
const MUSL_HINT = "use the native Alpine musl toolchain or run docker compose -f scripts/build/compose.yaml run --rm linux-musl --package";
const MUSL_FLAGS = ["-Clink-self-contained=no", "-Lnative=/runtime/rust-link"];
const MUSL_LIBRARIES = {
  "/usr/lib/libc.a": "35ca98213a94cd3cb48d303ddfc6a784692fdcfc6c4eddf9823e7983f2b01cc8",
  "/runtime/rust-link/libunwind.a": "18ad5e6b1b383da0f07b64e94f68f20021412490d38835e99268569a03c7f449",
};
const WINDOWS_CRT = ["-C", "target-feature=+crt-static"];
const WINDOWS_REPRO = [["-C", "link-arg=/Brepro"], ["-C", "strip=debuginfo"], ["-C", "link-arg=/DEBUG:NONE"]];
const USAGE = "Usage: node scripts/build/build.js [--check] [--debug | --package [--out <dir>]] [--target <triple>] [--crt static|dynamic] [--offline] [--workspace] [--json]";

class UsageError extends Error {}

function validateOptions(options) {
  if (options.target !== undefined && !TARGETS.has(options.target)) {
    throw new UsageError(`unsupported target: ${options.target}; expected ${[...TARGETS].join(", ")}`);
  }
  if (options.debug && options.package) throw new UsageError("--debug conflicts with --package");
  if (options.out !== undefined && (!options.out || !options.package)) {
    throw new UsageError("--out requires --package and a nonempty output path");
  }
  if ((options.workspace || options.json) && (options.check || options.package)) {
    throw new UsageError("--workspace and --json apply to binary builds");
  }
  if (options.crt !== undefined && (!["static", "dynamic"].includes(options.crt) ||
      (options.target ?? (process.platform === "win32" ? MSVC : null)) !== MSVC)) {
    throw new UsageError("--crt static|dynamic requires a Windows MSVC target");
  }
}

function releaseChannel(env) {
  const channel = env.NEXCAB_RELEASE_CHANNEL ?? "dev";
  if (!["dev", "candidate", "release"].includes(channel)) {
    throw new Error(`unsupported NEXCAB_RELEASE_CHANNEL: ${channel}`);
  }
  return channel;
}

function run(command, args, env, options = {}) {
  return childProcess.spawnSync(command, args, {
    cwd: ROOT,
    env,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true,
    ...options,
  });
}

function commandFailure(command, args, result) {
  if (result.error) return new Error(`could not run ${command}: ${result.error.message}`, { cause: result.error });
  const detail = (result.stderr || "").trim();
  const error = new Error(`${command} ${args.join(" ")} failed (${result.signal || `exit ${result.status}`})${detail ? `: ${detail}` : ""}`);
  error.status = result.status;
  return error;
}

function readCommand(command, args, env) {
  const result = run(command, args, env);
  if (result.error || result.status !== 0) throw commandFailure(command, args, result);
  return result.stdout;
}

function toolVersion(command, args, env, missing, label = command) {
  if (["rustc", "cargo"].includes(label) && lacksRustupHome(command, env)) {
    missing.push(`${label} is unavailable (the rustup toolchain directory is not initialized)`);
    return null;
  }
  const result = run(command, args, env, { timeout: 10000 });
  const diagnostic = result.stderr || "";
  const unavailable = !result.error && !result.signal && result.status !== 0 &&
    (/^error: (?:override )?toolchain ['"`].+['"`] is not installed\b/m.test(diagnostic) ||
     (label === "cargo-xwin" && /^error: no such command: [`'"]xwin[`'"]/m.test(diagnostic)));
  if (result.error?.code === "ENOENT" || unavailable) {
    missing.push(`${label} is unavailable${unavailable ? ` (${diagnostic.split(/\r?\n/, 1)[0]})` : ""}`);
    return null;
  }
  if (result.error || result.status !== 0) throw commandFailure(command, args, result);
  return result.stdout.trim();
}

function statOrMissing(file) {
  try {
    return fs.statSync(file);
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "ENOTDIR") return null;
    throw error;
  }
}

function searchDirectories(env) {
  const searchPath = Object.entries(env).find(([key]) => key.toUpperCase() === "PATH")?.[1] || "";
  return searchPath.split(path.delimiter).map((dir) => path.resolve(ROOT, dir.replace(/^"|"$/g, "")));
}

function lacksRustupHome(command, env) {
  const home = path.resolve(ROOT, env.RUSTUP_HOME || path.join(os.homedir(), ".rustup"));
  if (statOrMissing(home)?.isDirectory()) return false;
  const suffix = process.platform === "win32" ? ".exe" : "";
  const name = suffix && !command.toLowerCase().endsWith(suffix) ? command + suffix : command;
  const search = path.basename(name) === name ? searchDirectories(env) : [ROOT];
  for (const directory of search) {
    const executable = path.resolve(directory, name);
    const tool = statOrMissing(executable);
    if (!tool?.isFile()) continue;
    try {
      fs.accessSync(executable, fs.constants.X_OK);
    } catch (error) {
      if (["EACCES", "ENOENT", "ENOTDIR"].includes(error.code)) continue;
      throw error;
    }
    const rustupPath = path.join(path.dirname(executable), `rustup${suffix}`);
    const rustup = statOrMissing(rustupPath);
    if (!rustup?.isFile()) return false;
    if (tool.ino && tool.ino === rustup.ino && tool.dev === rustup.dev) return true;
    // Rustup may copy a proxy on Windows volumes without hardlink support.
    return process.platform === "win32" && tool.size === rustup.size &&
      fs.readFileSync(executable).equals(fs.readFileSync(rustupPath));
  }
  return false;
}

function rustFlags(env) {
  return env.CARGO_ENCODED_RUSTFLAGS !== undefined ? env.CARGO_ENCODED_RUSTFLAGS.split("\x1f").filter(Boolean) :
    (env.RUSTFLAGS ?? env.CARGO_BUILD_RUSTFLAGS ?? "").split(/\s+/).filter(Boolean);
}

function compactRustFlags(flags) {
  const compact = [];
  for (let index = 0; index < flags.length; index += 1) {
    let flag = flags[index];
    if (["-C", "-L"].includes(flag) && index + 1 < flags.length) {
      index += 1;
      flag += flags[index];
    }
    compact.push(flag);
  }
  return compact;
}

function appendRustFlags(env, additions) {
  const flags = rustFlags(env);
  const existing = compactRustFlags(flags);
  for (const addition of additions) {
    const key = addition.join("");
    if (!existing.includes(key)) {
      flags.push(...addition);
      existing.push(key);
    }
  }
  return { ...env, CARGO_ENCODED_RUSTFLAGS: flags.join("\x1f") };
}

function isRemap(flag) {
  return /^--remap-path-prefix=.+=[^=]+$/.test(flag);
}

function compilerOverride(env) {
  const toolOverride = /^(?:RUSTC(?:_(?:WORKSPACE_)?WRAPPER)?|RUSTDOC|CARGO_BUILD_RUST(?:C.*|DOC)|CARGO_TARGET_.*_(?:LINKER|RUNNER|RUSTFLAGS)|CARGO_PROFILE_.*|(?:CC|CXX|AR|CFLAGS|CXXFLAGS|CPPFLAGS|LDFLAGS)(?:_.*)?|CMAKE(?:_.*)?|(?:HOST|TARGET)_(?:CC|CXX|AR|CFLAGS|CXXFLAGS)|_?LINK_?)$/i;
  return Object.keys(env).find((key) => env[key] && toolOverride.test(key));
}

function disallowOverrides(env, flagsAllowed) {
  const override = compilerOverride(env);
  if (override) throw new Error(`controlled builds do not allow ${override} overrides`);
  const flags = compactRustFlags(rustFlags(env));
  if (flags.some((flag) => !flagsAllowed.includes(flag) && !isRemap(flag))) {
    throw new Error("controlled builds accept only the selected toolchain flags and explicit path remaps");
  }
}

function checkMuslPackage(env, missing) {
  const override = compilerOverride(process.env);
  if (override) throw new Error(`Linux musl packaging does not allow ${override} overrides`);
  const alpine = "/etc/alpine-release";
  const gcc = toolVersion("apk", ["--no-network", "list", "--installed", "gcc"], env, missing, "Alpine package database");
  const cc = toolVersion("cc", ["-dumpfullversion"], env, missing);
  if (!statOrMissing(alpine)?.isFile() || fs.readFileSync(alpine, "utf8").trim() !== "3.25.1" ||
      (gcc !== null && !/^gcc-15\.2\.0-r9(?:\s|$)/m.test(gcc)) || (cc !== null && cc !== "15.2.0")) {
    missing.push(`Alpine 3.25.1 with GCC 15.2.0-r9 is required; ${MUSL_HINT}`);
  }
  for (const [file, digest] of Object.entries(MUSL_LIBRARIES)) {
    const library = statOrMissing(file);
    if (!library) {
      missing.push(`the pinned musl build library ${file} is unavailable; ${MUSL_HINT}`);
    } else if (!library.isFile() || crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex") !== digest) {
      throw new Error(`the pinned musl build library ${file} has the wrong digest or file type`);
    }
  }
  const flags = compactRustFlags(rustFlags(env));
  if (flags.some((flag) => !MUSL_FLAGS.includes(flag) && !isRemap(flag))) {
    throw new Error("unsupported Rust flags conflict with the pinned musl linker flags");
  }
  if (!MUSL_FLAGS.every((flag) => flags.includes(flag))) {
    missing.push(`Linux packaging requires the pinned musl linker flags (${MUSL_FLAGS.join(" ")}); ${MUSL_HINT}`);
  }
}

function checkMsvc(env, missing, controlled) {
  const toolDir = env.VCToolsInstallDir;
  const sdkDir = env.WindowsSdkDir;
  const sdkVersion = (env.WindowsSDKVersion ?? "").replace(/[\\/]+$/, "");
  if (controlled && (!toolDir || path.basename(path.resolve(toolDir)) !== "14.44.35207" ||
      (env.VCToolsVersion && env.VCToolsVersion !== "14.44.35207") || sdkVersion !== "10.0.26100.0")) {
    throw new Error("controlled Windows builds require MSVC 14.44.35207 and SDK 10.0.26100.0");
  }
  const tools = ["cl.exe", "link.exe", "dumpbin.exe"];
  const dirs = searchDirectories(env);
  // Native MSVC tools use help switches that need not return zero. Locate the tools
  // in the initialized x64 environment and verify the matching SDK files directly.
  const expectedTools = toolDir && ["Hostx64", "Hostx86", "Hostarm64"].map(
    (host) => path.resolve(toolDir, "bin", host, "x64").toLowerCase());
  const toolsReady = expectedTools && tools.every((tool) => {
    const first = dirs.find((dir) => statOrMissing(path.join(dir, tool))?.isFile());
    return first && expectedTools.includes(path.resolve(first).toLowerCase());
  });
  if (!toolsReady || !statOrMissing(path.join(toolDir, "lib", "x64", "libcmt.lib"))?.isFile()) {
    missing.push("x64 MSVC tools and runtime are unavailable; open an x64 Visual Studio Developer shell");
  }
  const sdkFiles = [
    ["Include", sdkVersion, "um", "Windows.h"],
    ["Lib", sdkVersion, "um", "x64", "Kernel32.Lib"],
    ["Lib", sdkVersion, "ucrt", "x64", "libucrt.lib"],
  ];
  if (!sdkDir || !sdkVersion || !sdkFiles.every((components) => statOrMissing(path.join(sdkDir, ...components))?.isFile())) {
    missing.push("x64 Windows SDK and UCRT are unavailable; install the SDK and initialize the developer shell");
  }
}

function hasXwinCache(directory) {
  if (!directory) return false;
  const cache = path.resolve(directory, "xwin");
  if (!fs.lstatSync(cache, { throwIfNoEntry: false })?.isDirectory()) return false;
  const markerPath = path.join(cache, "DONE");
  const marker = fs.lstatSync(markerPath, { throwIfNoEntry: false });
  if (!marker?.isFile() || !marker.size || marker.size > 65536) return false;
  // cargo-xwin reads strict UTF-8 and only the actual first line for architectures.
  // Never admit a marker that could send an offline build down its download path.
  const text = fs.readFileSync(markerPath, "utf8");
  if (/[^\t\r\n\x20-\x7e]/.test(text)) return false;
  const [architectures, ...inputs] = text.split(/\r?\n/);
  if (!architectures.split(/[ \t]+/).includes("x86_64") ||
      !inputs.includes("Win11SDK_10.0.26100_libs_x86_64.msi") ||
      !inputs.includes("Microsoft.VC.14.44.17.14.CRT.x64.Desktop.base.vsix")) return false;
  const required = [
    "sdk/include/um/windows.h", "sdk/include/shared/minwindef.h", "sdk/include/ucrt/stdio.h",
    "crt/include/vcruntime.h", "sdk/lib/um/x86_64/kernel32.lib", "sdk/lib/ucrt/x86_64/libucrt.lib",
    "crt/lib/x86_64/libcmt.lib", "crt/lib/x86_64/vcruntime.lib", "crt/lib/x86_64/libvcruntime.lib",
  ];
  return required.every((relative) => {
    const name = path.join(cache, relative);
    const file = statOrMissing(name);
    if (!file?.isFile() || !file.size) return false;
    try {
      fs.accessSync(name, fs.constants.R_OK);
      return true;
    } catch (error) {
      if (["EACCES", "EPERM", "ENOENT"].includes(error.code)) return false;
      throw error;
    }
  });
}

function checkWindowsCross(env, target, rustc, cargo, missing) {
  if (rustc) {
    const dir = readCommand(env.RUSTC, ["--print", "target-libdir", "--target", target], env).trim();
    if (!dir || !path.isAbsolute(dir)) throw new Error(`rustc returned an invalid target library directory for ${target}`);
    if (!statOrMissing(dir)?.isDirectory() || !fs.readdirSync(dir).some((file) => /^(?:lib)?std-[0-9a-f]+\.rlib$/i.test(file))) {
      missing.push(`the Rust standard library for ${target} is unavailable`);
    }
  }
  toolVersion("llvm-readobj", ["--version"], env, missing);
  if (target === MINGW) {
    for (const tool of ["gcc", "g++", "ar", "ld"]) {
      toolVersion(`x86_64-w64-mingw32-${tool}`, ["--version"], env, missing);
    }
    return;
  }
  if (cargo) {
    const version = toolVersion("cargo", ["xwin", "--version"], env, missing, "cargo-xwin");
    if (version && !/^cargo-xwin(?:-xwin)? 0\.23\.1(?:\s|$)/.test(version)) {
      missing.push(`cargo-xwin 0.23.1 is required; found ${version}`);
    }
  }
  for (const tool of ["clang", "clang-cl", "lld-link"]) {
    toolVersion(tool, ["--version"], env, missing);
  }
  if (!env.XWIN_CACHE_DIR || !hasXwinCache(path.resolve(ROOT, env.XWIN_CACHE_DIR))) {
    missing.push("an authorized offline SDK cache (SDK 10.0.26100 and VC 14.44 for x86_64, including XWIN_CACHE_DIR/xwin/DONE) is required");
  }
}

function packagingDependencies() {
  return PACKAGING_DEPS.filter((name) => {
    try {
      require.resolve(name);
      return false;
    } catch (error) {
      if (error.code !== "MODULE_NOT_FOUND") throw error;
      return true;
    }
  });
}

function buildEnvironment(offline) {
  const env = { ...process.env, RUSTUP_AUTO_INSTALL: "0", GIT_OPTIONAL_LOCKS: "0",
    GIT_NO_REPLACE_OBJECTS: "1", GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0" };
  env.GIT_CEILING_DIRECTORIES = path.dirname(ROOT);
  env.RUSTC = env.RUSTC || env.CARGO_BUILD_RUSTC || "rustc";
  env.NEXCAB_RELEASE_CHANNEL = releaseChannel(env);
  if (offline) env.CARGO_NET_OFFLINE = "true";
  return env;
}

function preflight(options, checkPackaging = false) {
  validateOptions(options);
  const env = buildEnvironment(options.offline);
  const channel = env.NEXCAB_RELEASE_CHANNEL;
  const missing = [];
  if (channel !== "dev") {
    if (options.crt === "dynamic" || options.target === MINGW || options.target === GNU) {
      throw new Error("GNU targets and dynamic CRT require the dev channel");
    }
    const knownFlags = process.platform === "win32" ? [WINDOWS_CRT, ...WINDOWS_REPRO].map((flags) => flags.join("")) : MUSL_FLAGS;
    disallowOverrides(process.env, knownFlags);
    env.RUSTC_WRAPPER = "";
    env.RUSTC_WORKSPACE_WRAPPER = "";
    // An explicit flag setting also takes priority over invoking user Cargo configs.
    env.CARGO_ENCODED_RUSTFLAGS = rustFlags(env).join("\x1f");
  }
  if (Number(process.versions.node.split(".")[0]) < 20) missing.push(`Node.js 20 or newer is required; found ${process.version}`);
  const rustInfo = toolVersion(env.RUSTC, ["-vV"], env, missing, "rustc");
  const host = rustInfo?.match(/^host: (\S+)\r?$/m)?.[1];
  const rustc = rustInfo?.split(/\r?\n/, 1)[0];
  if (rustInfo !== null && (!host || !rustc.startsWith("rustc "))) throw new Error("rustc -vV did not report a version and host target");
  const target = options.target ?? (process.platform === "win32" ? MSVC : channel !== "dev" || options.package || host === MUSL ? MUSL : GNU);
  const platform = isWindows(target) ? "windows" : "linux";
  const cross = isWindows(target) && process.platform !== "win32";
  const crt = target === MSVC ? options.crt ?? (channel !== "dev" || options.package || cross ? "static" : "dynamic") : null;
  const nativeHost = process.platform === "win32" ? MSVC : target === MUSL ? MUSL : GNU;
  if (cross && channel !== "dev") throw new Error("Windows cross-builds require the dev channel");
  if (process.arch !== "x64" || (!cross && target !== nativeHost) || !["linux", "win32"].includes(process.platform)) {
    missing.push(`target ${target} is unavailable on ${process.platform}/${process.arch}`);
  }
  const expected = target === MUSL ? "1.100.1" : "1.100.0";
  if (rustc && rustc.split(/\s+/)[1] !== expected) missing.push(`rustc ${expected} is required; found ${rustc}`);
  if (host && host !== nativeHost) {
    missing.push(`Rust host ${nativeHost} is required; found ${host}${target === MUSL ? `; ${MUSL_HINT}` : ""}`);
  }
  const cargo = toolVersion("cargo", ["--version"], env, missing);
  if (cargo !== null && !cargo.startsWith("cargo ")) throw new Error("cargo --version did not report a version");
  if (cargo && cargo.split(/\s+/)[1] !== expected) missing.push(`cargo ${expected} is required; found ${cargo}`);
  for (const tool of ["git", "cmake"]) toolVersion(tool, ["--version"], env, missing);
  if (toolVersion("tar", ["--version"], env, missing) !== null) {
    // GNU tar can require an external gzip; BSD tar handles it internally.
    const args = ["-tzf", "-"];
    const test = run("tar", args, env, { input: gzipSync(Buffer.alloc(1024)), timeout: 10000 });
    if (test.error || test.signal) throw commandFailure("tar", args, test);
    if (test.status !== 0) {
      if (/gzip.*(?:cannot exec|not found|no such file)/i.test(test.stderr || "")) {
        missing.push("tar requires gzip to read compressed archives");
      } else {
        throw commandFailure("tar", args, test);
      }
    }
  }
  if (process.platform === "win32") {
    checkMsvc(env, missing, channel !== "dev");
  } else if (cross && process.platform === "linux") {
    checkWindowsCross(env, target, rustc, cargo, missing);
  } else if (process.platform === "linux") {
    for (const tool of ["cc", "readelf"]) toolVersion(tool, ["--version"], env, missing);
    if ((options.package || channel !== "dev") && target === MUSL && host === MUSL) checkMuslPackage(env, missing);
  }
  const toolsUnavailable = missing.length > 0;
  const npm = checkPackaging && options.package ? packagingDependencies() : [];
  if (npm.length) missing.push(`packaging dependencies are unavailable (${npm.join(", ")}); run ${INSTALL_DEPS}`);
  return { result: { ok: missing.length === 0, missing, target, platform, cross, crt }, env, channel, toolchain: { rustc, cargo }, toolsUnavailable };
}

function probe(options = {}) {
  return preflight(options, true).result;
}

function windowsBuildEnvironment(env, crt = "static") {
  // An explicit target keeps these CRT flags out of the host's build scripts and proc macros.
  const setting = crt === "static" ? WINDOWS_CRT : ["-C", "target-feature=-crt-static"];
  const opposite = crt === "static" ? "-crt-static" : "+crt-static";
  if (compactRustFlags(rustFlags(env)).some(flag => flag.startsWith("-Ctarget-feature=") &&
      flag.slice("-Ctarget-feature=".length).split(",").includes(opposite))) {
    throw new Error(`Rust target flags conflict with --crt ${crt}`);
  }
  return appendRustFlags(env, [setting]);
}

function gitState(env, channel) {
  if (channel !== "dev" && ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES"].some((key) => env[key])) {
    throw new Error(`${channel} requires a full Git checkout without Git path overrides`);
  }
  const args = ["rev-parse", "--show-toplevel"];
  const git = run("git", args, env);
  if (!git.error && git.status === 128 && /not a git repository/.test(git.stderr)) {
    if (channel !== "dev") throw new Error(`${channel} requires a clean, full Git checkout`);
    return { head: "unknown", tree: "unknown", dirty: null };
  }
  if (git.error || git.status !== 0) throw commandFailure("git", args, git);
  if (path.relative(fs.realpathSync(ROOT), fs.realpathSync(git.stdout.trim())) !== "") {
    throw new Error("Git worktree root does not match the NexCab source root");
  }
  const headArgs = ["rev-parse", "--verify", "--quiet", "HEAD"];
  const headResult = run("git", headArgs, env);
  const hasHead = !headResult.error && headResult.status === 0;
  const unborn = !headResult.error && headResult.status === 1 && !headResult.stderr;
  if (!hasHead && !unborn) throw commandFailure("git", headArgs, headResult);
  const head = hasHead ? headResult.stdout.trim() : "unknown";
  const tree = hasHead ? readCommand("git", ["rev-parse", "--verify", "HEAD^{tree}"], env).trim() : "unknown";
  if (hasHead && ![head, tree].every((id) => /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(id))) {
    throw new Error("Git did not report a valid source commit and tree");
  }
  const dirty = readCommand("git", ["status", "--porcelain", "--untracked-files=normal"], env).length > 0;
  if (channel !== "dev" && (!hasHead || dirty || readCommand("git", ["rev-parse", "--is-shallow-repository"], env).trim() !== "false")) {
    throw new Error(`${channel} requires a clean, full Git checkout`);
  }
  if (channel !== "dev") {
    const files = readCommand("git", ["ls-files", "-v", "-z"], env).split("\0").filter(Boolean);
    if (!files.length || files.some((file) => !file.startsWith("H "))) {
      throw new Error("controlled builds require a full Git checkout without sparse or assume-unchanged entries");
    }
  }
  return { head, tree, dirty };
}

function getSource() {
  const env = buildEnvironment(false);
  const channel = env.NEXCAB_RELEASE_CHANNEL;
  return { channel, git: gitState(env, channel) };
}

async function prepareWorkspace(env, offline) {
  await prepare(ROOT, { offline: offline === true });
  const args = ["metadata", "--locked", "--no-deps", "--format-version", "1"];
  if (offline) args.push("--offline");
  const raw = JSON.parse(readCommand("cargo", args, env));
  const members = raw.packages.filter((member) => raw.workspace_members.includes(member.id));
  const version = members.find((member) => member.name === "nexcab-cli")?.version;
  if (!version || members.length !== raw.workspace_members.length || members.some((member) => member.version !== version)) {
    throw new Error("Cargo workspace members do not report a single product version");
  }
  return { version, members: members.map((member) => member.name).sort() };
}

function parseWorkspace({ offline } = {}) {
  return prepareWorkspace(buildEnvironment(offline), offline);
}

function versionDisplay(version, channel, git) {
  const core = "(?:0|[1-9]\\d*)";
  const release = `${core}\\.${core}\\.${core}`;
  const rc = "-rc\\.[1-9][0-9]*";
  const pattern = channel === "release" ? release : channel === "candidate" ? release + rc : `${release}(?:${rc})?`;
  if (!new RegExp(`^${pattern}$`).test(version)) throw new Error(`${channel} cannot use product version ${version}`);
  if (channel !== "dev") return version;
  return `${version}+dev.${git.head.slice(0, 12)}${git.dirty ? ".dirty" : ""}`;
}

function compile(args, env, targetDir, target, profile) {
  const result = run("cargo", args, env, { stdio: ["ignore", "pipe", "inherit"] });
  if (result.error || result.status !== 0) throw commandFailure("cargo", args, result);
  const binaries = {};
  const suffix = isWindows(target) ? ".exe" : "";
  for (const line of result.stdout.split(/\r?\n/).filter(Boolean)) {
    const message = JSON.parse(line);
    if (message.reason !== "compiler-artifact" || !message.executable || !message.target?.kind?.includes("bin")) continue;
    const name = message.target.name;
    if (!BINARIES.includes(name)) continue;
    const executable = path.resolve(ROOT, message.executable);
    const expected = path.join(targetDir, target, profile, `${name}${suffix}`);
    if (path.relative(expected, executable) !== "" || Object.hasOwn(binaries, name)) {
      throw new Error(`Cargo reported an unexpected executable for ${name}: ${executable}`);
    }
    binaries[name] = executable;
  }
  for (const name of BINARIES) {
    if (!binaries[name]) throw new Error(`Cargo did not report the current ${name} executable`);
  }
  return binaries;
}

async function build(options = {}) {
  const { result, channel, toolchain, env } = preflight(options);
  const { target, platform, cross, crt } = result;
  const xwin = cross && target === MSVC;
  if (!result.ok) throw new Error(result.missing.join("\n"));
  const git = gitState(env, channel);
  const metadata = await prepareWorkspace(env, options.offline);
  const version = metadata.version;
  const display = versionDisplay(version, channel, git);

  // The platform build script tracks HEAD and the index. A separate cache also
  // covers a dirty-status change caused only by unstaged or untracked files.
  const source = channel === "dev" ? `${channel}-${git.head.slice(0, 12)}${git.dirty ? "-dirty" : ""}` : channel;
  const targetDir = path.resolve(ROOT, env.CARGO_TARGET_DIR || env.CARGO_BUILD_TARGET_DIR || "target",
    crt === "dynamic" ? `${source}-dynamic` : source);
  env.CARGO_TARGET_DIR = targetDir;
  let cargoEnv = target === MSVC ? windowsBuildEnvironment(env, crt) : env;
  if (target === MSVC && !options.debug) cargoEnv = appendRustFlags(cargoEnv, WINDOWS_REPRO);
  if (options.package || cross) {
    const cargoHome = path.resolve(ROOT, env.CARGO_HOME || path.join(os.homedir(), ".cargo"));
    cargoEnv = appendRustFlags(cargoEnv, [
      [`--remap-path-prefix=${ROOT}=/src`],
      [`--remap-path-prefix=${cargoHome}=/cargo`],
      [`--remap-path-prefix=${targetDir}=/target`],
    ]);
  }
  if (xwin) {
    const sdk = path.resolve(ROOT, cargoEnv.XWIN_CACHE_DIR);
    for (const key of Object.keys(cargoEnv)) {
      if (key.startsWith("XWIN_")) delete cargoEnv[key];
    }
    Object.assign(cargoEnv, { XWIN_CACHE_DIR: sdk, XWIN_ARCH: "x86_64", XWIN_VARIANT: "desktop", XWIN_HTTP_RETRIES: "0" });
  }
  const profile = options.debug ? "debug" : "release";
  const args = [...(xwin ? ["xwin"] : []), "build", "--locked", options.workspace ? "--workspace" : "--bins", "--target", target];
  if (!options.debug) args.push("--release");
  if (options.offline) args.push("--offline");
  args.push("--message-format=json-render-diagnostics");
  const binaries = compile(args, cargoEnv, targetDir, target, profile);

  const { inspectBinary } = require("./inspect.js");
  for (const binary of Object.values(binaries)) inspectBinary(binary, { platform, target, cross, crt, staticLinux: target === MUSL });
  const versions = { nexcab: null, nexcabd: null };
  if (!cross) {
    for (const name of BINARIES) {
      const versionLine = readCommand(binaries[name], ["--version"], env).replace(/\r?\n$/, "");
      if (versionLine !== `${name} ${display}`) throw new Error(`unexpected version from ${name}: ${JSON.stringify(versionLine)}`);
      versions[name] = versionLine;
    }
  }
  const after = gitState(env, channel);
  if (after.head !== git.head || after.tree !== git.tree || after.dirty !== git.dirty) {
    throw new Error("Git source identity changed during the build");
  }
  return { platform, target, cross, crt, binaries, versions, buildArgs: `cargo ${args.join(" ")}`, channel, git, version, toolchain, metadata };
}

async function main(argv) {
  let options;
  try {
    ({ values: options } = parseArgs({ args: argv, options: {
      check: { type: "boolean" },
      debug: { type: "boolean" },
      offline: { type: "boolean" },
      package: { type: "boolean" },
      workspace: { type: "boolean" },
      json: { type: "boolean" },
      target: { type: "string" },
      crt: { type: "string" },
      out: { type: "string" },
      help: { type: "boolean", short: "h" },
    } }));
    validateOptions(options);
  } catch (error) {
    console.error(`build: ${error.message}\n${USAGE}`);
    return 2;
  }
  if (options.help) {
    console.log(USAGE);
    return 0;
  }
  try {
    if (options.check) {
      const { result, toolsUnavailable } = preflight(options, true);
      if (!result.ok) {
        console.error(result.missing.join("\n"));
        return toolsUnavailable ? 3 : 1;
      }
      console.log(`Build environment ready for ${result.target}${result.cross ? " (cross)" : ""}`);
    } else if (options.package) {
      const target = options.target ?? (process.platform === "win32" ? MSVC : MUSL);
      const platform = isWindows(target) ? "windows" : "linux";
      const args = [path.join(__dirname, "package.js"), "--platform", platform, "--target", target];
      if (options.crt !== undefined) args.push("--crt", options.crt);
      if (options.offline) args.push("--offline");
      if (options.out !== undefined) args.push("--out", options.out);
      const result = run(process.execPath, args, process.env, { cwd: process.cwd(), stdio: "inherit" });
      if (result.error || result.status !== 0) throw commandFailure(process.execPath, args, result);
    } else {
      const result = await build(options);
      if (options.json) {
        console.log(JSON.stringify({ target: result.target, binaries: result.binaries }));
      } else {
        for (const [name, file] of Object.entries(result.binaries)) {
          console.log(`${name}: ${file}${result.versions[name] ? ` (${result.versions[name]})` : " (cross build, version unavailable)"}`);
        }
      }
    }
    return 0;
  } catch (error) {
    console.error(`build: ${error.message}`);
    if (!options.check && Number.isInteger(error.status) && error.status > 0) return error.status;
    return 1;
  }
}

module.exports = { build, probe, windowsBuildEnvironment, getSource, parseWorkspace, hasXwinCache };

if (require.main === module) {
  main(process.argv.slice(2)).then((status) => { process.exitCode = status; });
}
