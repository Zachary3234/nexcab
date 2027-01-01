#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const nodeModule = require("node:module");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { parseArgs } = require("node:util");
const { devDependencies } = require("../../package.json");

const ROOT = path.resolve(__dirname, "../..");
const USAGE = `Usage: npm run verify -- [--full | --rust | --docs | --build-only] [--platform linux|windows] [--offline]

  Default       Check repository scripts and run the native Rust verification.
  --full        Include the platform-specific CI fixtures.
  --rust        Run only the locked Rust checks, approved tests and workspace build.
  --docs        Check the staged Git documentation and run the documentation fixtures.
  --build-only  Build development binaries. Selecting another platform enables this mode.
  --offline     Use preloaded dependencies and Docker images.

  Requires Node.js and Git. Script checks need Node.js 20.19+ and
  npm ci --ignore-scripts --no-audit --no-fund. Linux full needs Node.js
  22.15+ with module.registerHooks (CI uses 24.21.0) and an unprivileged
  user. Windows Rust verification needs an x64 Visual
  Studio Developer shell. Linux Docker verification needs an existing
  linux-verify image; see scripts/build/README.md.
`;
const BUILD = "scripts/build/build.js";
const MSVC = "x86_64-pc-windows-msvc";
const MUSL = "x86_64-unknown-linux-musl";
const GNU = "x86_64-unknown-linux-gnu";

class CommandError extends Error {
  constructor(label, result) {
    super(`${label} failed (${result.error?.message || result.signal || `exit ${result.status}`})`);
    this.status = result.status || 1;
  }
}

function parseOptions(args, host) {
  const flag = { type: "boolean" };
  const { values, tokens } = parseArgs({ args, tokens: true, options: {
    full: flag, rust: flag, docs: flag, "build-only": flag, offline: flag,
    help: { ...flag, short: "h" }, platform: { type: "string" },
  } });
  const names = tokens.filter(token => token.kind === "option").map(token => token.name);
  if (new Set(names).size !== names.length) throw new Error("duplicate option");
  if (values.help) return { help: true };
  const modes = ["full", "rust", "docs", "build-only"].filter(mode => values[mode]);
  if (modes.length > 1) throw new Error("choose only one verification mode");
  const platform = values.platform ?? host;
  if (!["linux", "windows"].includes(platform)) throw new Error("--platform must be linux or windows");
  if (!["linux", "windows"].includes(host)) throw new Error("verify requires a Linux or Windows host");
  const cross = platform !== host;
  if (cross && modes.length && modes[0] !== "build-only") {
    throw new Error("cross-platform selection only supports --build-only");
  }
  return { platform, cross, mode: cross ? "build-only" : modes[0] ?? "default", offline: values.offline };
}

function makeRunner(root, spawn, log) {
  return (label, file, args, env, capture) => {
    const heading = `== ${label} ==\n${[file, ...args].map(arg => JSON.stringify(arg)).join(" ")}\n`;
    console.log(`[verify] ${label}`);
    if (log !== undefined) fs.writeSync(log, `\n${heading}`);
    const stdio = ["ignore", capture ? "pipe" : log ?? "inherit", capture === "probe" ? "pipe" : log ?? "inherit"];
    const result = spawn(file, args, { cwd: root, env, stdio, encoding: "utf8", windowsHide: true });
    if (capture) {
      const output = (result.stdout || "") + (result.stderr || "");
      if (log !== undefined) fs.writeSync(log, output);
      else if (output) process.stdout.write(output);
    }
    if (log !== undefined) {
      const outcome = result.error?.message || result.signal || `exit ${result.status}`;
      fs.writeSync(log, `\n[verify] ${label} (${outcome})\n`);
    }
    if (capture !== "probe" && (result.error || result.status !== 0)) {
      throw new CommandError(label, result);
    }
    return result;
  };
}

function logTail(log) {
  const size = fs.fstatSync(log).size;
  const bytes = Buffer.alloc(Math.min(size, 16 * 1024));
  fs.readSync(log, bytes, 0, bytes.length, size - bytes.length);
  return bytes.toString("utf8").trimEnd().split(/\r?\n/).slice(-25).join("\n");
}

function npmStage(run, script, env, host) {
  const npm = env.npm_execpath;
  if (npm && /\.[cm]?js$/i.test(npm)) {
    run(script, process.execPath, [npm, "run", script], env);
  } else if (host === "windows") {
    run(script, "cmd.exe", ["/d", "/c", "npm.cmd", "run", script], env);
  } else {
    run(script, "npm", ["run", script], env);
  }
}

function hasNode(major, minor) {
  const [currentMajor, currentMinor] = process.versions.node.split(".").map(Number);
  return currentMajor > major || (currentMajor === major && currentMinor >= minor);
}

function requireNodeTools(options) {
  if (!hasNode(20, 0)) throw new Error("Node.js 20 or newer is required to run verify");
  if (options.mode === "build-only" || options.mode === "rust") return;
  if (options.mode === "full" && options.platform === "linux" &&
      (!hasNode(22, 15) || typeof nodeModule.registerHooks !== "function")) {
    throw new Error("Linux --full requires host Node.js 22.15 or newer with module.registerHooks. CI uses Node.js 24.21.0");
  }
  if (!hasNode(20, 19)) throw new Error("Node.js 20.19 or newer is required for repository script checks");
  const missing = Object.keys(devDependencies).filter(name => {
    try {
      require.resolve(name);
      return false;
    } catch (error) {
      if (error.code !== "MODULE_NOT_FOUND") throw error;
      return true;
    }
  });
  if (missing.length) {
    const offline = options.offline ? " --offline" : "";
    throw new Error(`missing Node.js dependencies (${missing.join(", ")}); run npm ci${offline} --ignore-scripts --no-audit --no-fund`);
  }
}

function platformBuild(run, host, options, env) {
  const target = options.cross ? options.platform === "windows" ? "windows-gnu" : "linux-musl" : null;
  if (host === "linux") {
    const args = ["scripts/build.sh", "--debug"];
    if (target) args.push("--docker", "--target", target);
    if (options.offline) args.push("--offline");
    run("Build development binaries", "bash", args, env);
  } else {
    const args = ["-NoProfile", "-NonInteractive", "-File", "scripts/build.ps1", "-Debug"];
    if (target) args.push("-Docker", "-Target", target);
    if (options.offline) args.push("-Offline");
    run("Build development binaries", "powershell.exe", args, env);
  }
}

function hasRustComponents(run, env) {
  const missing = [];
  for (const component of ["fmt", "clippy"]) {
    const label = `Check cargo ${component} availability`;
    const result = run(label, "cargo", [component, "--version"], env, "probe");
    if (!result.error && result.status === 0) continue;
    const diagnostic = result.stderr || "";
    const missingTool = new RegExp(`^error: (?:no such command: [\`'"]${component}[\`'"]|[\`'"]cargo-${component}[\`'"] is not installed)(?:\\s|$)`, "m");
    if (result.error?.code === "ENOENT" || (!result.error && !result.signal && missingTool.test(diagnostic))) {
      missing.push(component);
    } else {
      throw new CommandError(label, result);
    }
  }
  if (missing.length) console.log(`[verify] Missing Cargo components ${missing.join(", ")}`);
  return missing.length === 0;
}

function nativeTarget(run, env, host, offline) {
  const label = "Check native build environment";
  const result = run(label, process.execPath, [BUILD, "--check", "--debug", ...offline], env, "probe");
  if (!result.error && result.status === 3) return null;
  if (result.error || result.status !== 0) throw new CommandError(label, result);
  const target = /^Build environment ready for (\S+)\r?$/m.exec(result.stdout || "")?.[1];
  if (!(host === "linux" ? [GNU, MUSL] : [MSVC]).includes(target)) {
    throw new Error("build preflight did not identify a native Rust target");
  }
  return hasRustComponents(run, env) ? target : null;
}

function debugBuild(output, expectedTarget, host) {
  const { binaries, target } = JSON.parse(output);
  if (target !== expectedTarget || !path.isAbsolute(binaries.nexcab) || !path.isAbsolute(binaries.nexcabd)) {
    throw new Error("the binary build returned unexpected fixture paths or target");
  }
  const binDir = path.dirname(binaries.nexcab);
  const suffix = host === "windows" ? ".exe" : "";
  if (path.basename(binDir) !== "debug") throw new Error("the binary build did not return debug fixtures");
  for (const name of ["nexcab", "nexcabd"]) {
    const file = path.join(binDir, name + suffix);
    if (file !== binaries[name] || !fs.statSync(file, { throwIfNoEntry: false })?.isFile()) {
      throw new Error(`missing current debug binary ${file}`);
    }
  }
  return { directory: path.dirname(binDir), binaries };
}

function runRust(run, env, options, target, root, work) {
  const offline = options.offline ? ["--offline"] : [];
  const targetRoot = path.resolve(root, env.CARGO_TARGET_DIR || env.CARGO_BUILD_TARGET_DIR || "target");
  const cargoEnv = { ...env, CARGO_TARGET_DIR: targetRoot, CARGO_BUILD_TARGET: target };
  const linuxFixtures = options.mode === "full" && options.platform === "linux";
  if (linuxFixtures) {
    cargoEnv.CARGO_PROFILE_DEV_DEBUG = "0";
    cargoEnv.CARGO_PROFILE_TEST_DEBUG = "0";
  }
  const cargo = (label, args) => run(label, "cargo", args, cargoEnv);
  const node = (label, args, overrides = {}, capture) => run(label, process.execPath, args, { ...cargoEnv, ...overrides }, capture);
  node("Prepare russh", ["scripts/build/prepare-russh.js", ...offline]);
  cargo("Check Rust formatting", ["fmt", "--all", "--", "--check"]);
  cargo("Check locked workspace", ["check", "--workspace", "--locked", ...offline]);
  cargo("Run Clippy", ["clippy", "--workspace", "--all-targets", "--locked", ...offline, "--", "-D", "warnings"]);
  node("Run approved Rust tests", ["scripts/checks/rust-tests.js", ...offline]);
  const args = [BUILD, "--debug", "--target", target, ...offline];
  const result = node("Build locked workspace", [...args, "--workspace", "--json"], {}, "report");
  const workspace = debugBuild(result.stdout, target, options.platform);
  if (options.mode !== "rust") {
    node("Check version consistency", [
      "scripts/checks/versions.js", "--mode", "dev", "--check-ci",
      "--bin-nexcab", workspace.binaries.nexcab, "--bin-nexcabd", workspace.binaries.nexcabd,
    ]);
  }

  if (options.mode === "full" && options.platform === "windows") {
    const archive = node("Build Windows static CRT archive fixtures", [...args, "--crt", "static", "--json"],
      { CARGO_TARGET_DIR: path.join(work, "archive-build") }, "report");
    const archiveTarget = debugBuild(archive.stdout, target, "windows").directory;
    npmStage(run, "test-archives", { ...cargoEnv, CARGO_TARGET_DIR: archiveTarget, NEXCAB_TEST_PROFILE: "debug" }, "windows");
  }
  if (linuxFixtures) {
    const fixtureEnv = { ...cargoEnv, CARGO_TARGET_DIR: workspace.directory, NEXCAB_TEST_PROFILE: "debug" };
    npmStage(run, "test-packaging", fixtureEnv, "linux");
    npmStage(run, "test-upgrade", fixtureEnv, "linux");
  }
}

function verifyContainer(mode, offline, inheritedEnv) {
  const run = makeRunner(ROOT, spawnSync);
  const env = { ...inheritedEnv };
  if (offline) {
    env.CARGO_NET_OFFLINE = "true";
    env.npm_config_offline = "true";
  }
  if (!hasRustComponents(run, env)) throw new Error("refresh the linux-verify image with the required Rust components");
  if (mode === "full" && process.getuid() === 0) throw new Error("Linux installation and upgrade tests require a non-root user");
  runRust(run, env, { platform: "linux", mode, offline }, MUSL, ROOT);
  return 0;
}

function main(args, { platform = process.platform, spawn = spawnSync, root = ROOT } = {}) {
  const host = platform === "win32" ? "windows" : platform;
  let options;
  try {
    options = parseOptions(args, host);
  } catch (error) {
    console.error(`verify: ${error.message}\n${USAGE}`);
    return 2;
  }
  if (options.help) {
    console.log(USAGE);
    return 0;
  }
  let log;
  try {
    const logs = path.join(root, "target", "verify");
    fs.mkdirSync(logs, { recursive: true });
    const work = fs.mkdtempSync(path.join(logs, "run-"));
    const logfile = path.join(work, "run.log");
    log = fs.openSync(logfile, "w+");
    console.log(`[verify] ${options.platform} ${options.mode}\n[verify] Log ${logfile}`);
    const run = makeRunner(root, spawn, log);
    const env = {
      ...process.env, NEXCAB_RELEASE_CHANNEL: "dev", RUSTUP_AUTO_INSTALL: "0",
      GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0",
    };
    if (options.offline) {
      env.CARGO_NET_OFFLINE = "true";
      env.npm_config_offline = "true";
    }
    const offline = options.offline ? ["--offline"] : [];
    requireNodeTools(options);
    if (options.mode !== "build-only" && options.mode !== "rust") {
      run("Check host Git", "git", ["--version"], env);
    }
    if (options.mode === "build-only") {
      platformBuild(run, host, options, env);
    } else if (options.mode === "docs") {
      run("Check staged documentation", process.execPath, ["scripts/checks/docs.js"], env);
      npmStage(run, "test-docs", env, host);
    } else {
      const target = nativeTarget(run, env, host, offline);
      if (!target && host === "windows") {
        throw new CommandError("Native Windows validation is unavailable. Use a Windows x64 developer shell or select --build-only", { status: 3 });
      }
      if (options.mode !== "rust") {
        npmStage(run, "test-verify", env, host);
        npmStage(run, "test-prepare", env, host);
        run("Check staged documentation", process.execPath, ["scripts/checks/docs.js"], env);
      }
      if (target) {
        runRust(run, env, options, target, root, work);
      } else {
        run("Run Rust verification in Linux Docker", "bash", [
          "scripts/build.sh", "--docker", "--target", "linux-musl", "--verify", options.mode, ...offline,
        ], env);
      }
      if (options.mode === "full") {
        npmStage(run, "test-docs", env, host);
        if (host === "linux") {
          run("Test the commit message validator", "bash", ["tests/checks/test-commit-messages.sh"], env);
          for (const script of ["test-archives", "test-versions", "test-release", "test-build", "test-workflows"]) {
            npmStage(run, script, env, host);
          }
        }
      }
    }
    fs.writeSync(log, "\n[verify] Passed\n");
    console.log("[verify] Passed");
    return 0;
  } catch (error) {
    const message = `[verify] ${error.message}`;
    console.error(message);
    if (log !== undefined) {
      const tail = logTail(log);
      if (tail) console.error(tail);
      fs.writeSync(log, `\n${message}\n`);
    }
    return error.status || 1;
  } finally {
    if (log !== undefined) fs.closeSync(log);
  }
}

module.exports = { main, verifyContainer };
if (require.main === module) process.exitCode = main(process.argv.slice(2));
