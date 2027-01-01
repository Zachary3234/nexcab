#!/usr/bin/env node
// Regression tests for the offline packaging and installer pipeline.
//
// Run with: node --test tests/build/test-packaging.js
// The tests package the repository with prebuilt debug binaries
// (--bin-dir --skip-build) into temporary directories, install into a
// temporary HOME, and exercise the real daemon lifecycle. Windows packaging
// is covered by archive/manifest/text sanity checks only (including the
// controlled archive-copy/extracted-tree source and helper ordering); SCM and
// real PowerShell execution are verified on a real Windows host (see the
// deployment guide).
"use strict";

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { test } = require("node:test");
const { parseToml } = require("../../scripts/lib/metadata.js");
const { readTarGz, readZip, writeTarGz, writeZip } = require("../../scripts/lib/archive.js");
const { windowsBuildEnvironment, checkWindowsRuntime } = require("../../scripts/build/package.js");
const { freeLoopbackPorts } = require("../fixtures/ports.cjs");

const REPO_ROOT = path.resolve(__dirname, "../..");
const PACKAGE_JS = require.resolve("../../scripts/build/package.js");
const WORKSPACE_VERSION = parseToml(
  fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml")),
).workspace.package.version;
const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "np-"));

function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd || REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    env: options.env || process.env,
    timeout: options.timeout || 300000,
  });
  if (result.error) {
    throw new Error(`failed to run ${command}: ${result.error.message}`);
  }
  return {
    status: result.status,
    stdout: result.stdout || "",
    stderr: result.stderr || "",
  };
}

function makeTempDir(label) {
  const dir = path.join(TMP_ROOT, label);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function findDebugBinaries() {
  const candidates = [];
  if (process.env.CARGO_TARGET_DIR) {
    candidates.push(path.join(process.env.CARGO_TARGET_DIR, "debug"));
  }
  candidates.push(path.join(REPO_ROOT, "target", "debug"));
  for (const dir of candidates) {
    if (
      fs.existsSync(path.join(dir, "nexcab")) &&
      fs.existsSync(path.join(dir, "nexcabd"))
    ) {
      return dir;
    }
  }
  // Build the debug binaries once so the packaging tests can run anywhere.
  const build = run("cargo", ["build", "--locked", "--bins"]);
  if (build.status !== 0) {
    throw new Error(
      "no prebuilt nexcab/nexcabd found and debug build failed: " +
        (build.stderr || "").slice(0, 500),
    );
  }
  for (const dir of candidates) {
    if (
      fs.existsSync(path.join(dir, "nexcab")) &&
      fs.existsSync(path.join(dir, "nexcabd"))
    ) {
      return dir;
    }
  }
  throw new Error("debug build completed but binaries were not found");
}

const BIN_DIR = findDebugBinaries();

function buildLinuxPackage(outDir, version) {
  fs.mkdirSync(outDir, { recursive: true });
  const args = [
    PACKAGE_JS,
    "--platform",
    "linux",
    "--arch",
    "x86_64",
    "--out",
    outDir,
    "--bin-dir",
    BIN_DIR,
    "--skip-build",
  ];
  if (version) args.push("--version", version);
  const result = run("node", args);
  if (result.status !== 0) {
    throw new Error(`packaging failed: ${result.stderr}`);
  }
  const archive = path.join(
    outDir,
    `nexcab-${version || WORKSPACE_VERSION}-linux-x86_64.tar.gz`,
  );
  if (!fs.existsSync(archive)) {
    throw new Error(`archive not produced: ${archive}`);
  }
  return archive;
}

let defaultArchive;

function copyLinuxPackage(outDir) {
  // Reuse the default build, while giving every case its own archive and digest.
  defaultArchive ??= buildLinuxPackage(path.join(TMP_ROOT, ".default-linux-package"));
  fs.mkdirSync(outDir, { recursive: true });
  const archive = path.join(outDir, path.basename(defaultArchive));
  for (const suffix of ["", ".sha256"]) {
    fs.copyFileSync(defaultArchive + suffix, archive + suffix, fs.constants.COPYFILE_EXCL);
  }
  return archive;
}

function extractArchive(archive, destination) {
  fs.mkdirSync(destination, { recursive: true });
  // Preserve the modes of our test archives even under a restrictive umask.
  const result = run("tar", ["-xpzf", archive, "-C", destination]);
  if (result.status !== 0) {
    throw new Error(`extraction failed: ${result.stderr}`);
  }
  return destination;
}

function readManifest(extractDir) {
  return JSON.parse(
    fs.readFileSync(path.join(extractDir, "manifest.json"), "utf8"),
  );
}

function verifyArchive(archive, extraArgs = []) {
  return run("node", [PACKAGE_JS, "--verify", archive, ...extraArgs]);
}

function writeExternalDigest(archive) {
  const digest = sha256(fs.readFileSync(archive));
  fs.writeFileSync(
    `${archive}.sha256`,
    `${digest}  ${path.basename(archive)}\n`,
  );
}

function archiveFixtureEntries(root) {
  const entries = [];
  const walk = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const source = path.join(dir, entry.name);
      const name = prefix ? `${prefix}/${entry.name}` : entry.name;
      const mode = fs.lstatSync(source).mode & 0o7777;
      if (entry.isDirectory()) {
        entries.push({ name: `${name}/`, mode, type: "directory" });
        walk(source, name);
      } else {
        assert.ok(entry.isFile(), `unexpected fixture file type: ${source}`);
        entries.push({ name, mode, data: fs.readFileSync(source) });
      }
    }
  };
  walk(root, "");
  return entries;
}

async function rearchiveFixture(srcDir, outArchive, extraEntries = []) {
  const entries = [...archiveFixtureEntries(srcDir), ...extraEntries];
  const archive = outArchive.endsWith(".zip") ? await writeZip(entries) : await writeTarGz(entries);
  fs.writeFileSync(outArchive, archive);
  writeExternalDigest(outArchive);
  return outArchive;
}

function startDaemon(t, installDir, home, runtimeDir, env = process.env) {
  const child = spawn(
    path.join(installDir, "bin", "nexcabd"),
    home === undefined ? [] : ["--home", home],
    {
      env: { ...env, XDG_RUNTIME_DIR: runtimeDir },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  t.after(() => stopDaemon(child));
  child.stdout.resume();
  child.stderr.resume();
  return child;
}

function installedCli(installDir) {
  return path.join(installDir, "bin", "nexcab");
}

function runInstalledCli(installDir, runtimeDir, args, env = process.env) {
  return run(installedCli(installDir), args, {
    env: { ...env, XDG_RUNTIME_DIR: runtimeDir },
  });
}

async function waitForStatus(installDir, runtimeDir, env = process.env, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = runInstalledCli(installDir, runtimeDir, ["status"], env);
    if (last.status === 0) return last;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return last;
}

async function stopDaemon(child) {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode;
  child.kill("SIGTERM");
  const code = await new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve(null);
    }, 20000);
    child.once("exit", (exitCode) => {
      clearTimeout(timer);
      resolve(exitCode);
    });
  });
  return code;
}

async function prepareHome(home) {
  const [nodePort, gatewayPort] = await freeLoopbackPorts(2);
  fs.mkdirSync(home, { recursive: true });
  fs.chmodSync(home, 0o700);
  fs.writeFileSync(
    path.join(home, "config.toml"),
    `[daemon]\nport = ${nodePort}\nlisten = ["127.0.0.1"]\nmode = "passive"\ngateway = "127.0.0.1:${gatewayPort}"\n`,
  );
}

function prepareRuntime(runtimeDir) {
  fs.mkdirSync(runtimeDir, { recursive: true });
  fs.chmodSync(runtimeDir, 0o700);
}

// A stub systemctl that records every invocation line and exits 0.
function makeSystemctlStub(work, label, logPath) {
  const stubDir = path.join(work, label);
  fs.mkdirSync(stubDir, { recursive: true });
  fs.writeFileSync(
    path.join(stubDir, "systemctl"),
    `#!/bin/sh\nprintf '%s\\n' "$*" >> "${logPath}"\nexit 0\n`,
    { mode: 0o755 },
  );
  return stubDir;
}

function readStubLog(logPath) {
  return fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8") : "";
}

// Text-only delimiter sanity for the PowerShell/C# packaging sources: no
// Windows host is available here, so a full parse is impossible; balanced
// braces/parens/brackets and paired here-strings catch gross corruption.
function assertBalancedDelimiters(name, content) {
  const pairs = [
    ["{", "}"],
    ["(", ")"],
    ["[", "]"],
  ];
  for (const [open, close] of pairs) {
    let depth = 0;
    let minDepth = 0;
    for (const ch of content) {
      if (ch === open) depth += 1;
      else if (ch === close) {
        depth -= 1;
        if (depth < minDepth) minDepth = depth;
      }
    }
    if (depth !== 0 || minDepth < 0) {
      throw new Error(`${name} has unbalanced ${open}${close} delimiters`);
    }
  }
  const openers = (content.match(/@"\r?\n/g) || []).length;
  const closers = (content.match(/^"@/gm) || []).length;
  if (openers !== closers) {
    throw new Error(`${name} has unpaired here-strings (${openers} openers, ${closers} closers)`);
  }
}

function install(installArgs) {
  const script = path.join(installArgs.extractDir, "install.sh");
  return run("bash", [script, ...installArgs.args], {
    env: { ...process.env, ...(installArgs.env || {}) },
  });
}

test("notice indexes resolve to unique matching texts across both files", () => {
  const texts = new Set();
  const references = new Set();
  for (const name of ["THIRD-PARTY-NOTICES.txt", "TOOLCHAIN-NOTICES.txt"]) {
    const content = fs.readFileSync(path.join(REPO_ROOT, "scripts", "build", "packaging", name), "utf8");
    const [index, ...blocks] = content.split(/^=== ([0-9a-f]{12}) ===\n/m);
    const ids = index.match(/\b[0-9a-f]{12}\b/g);
    assert.ok(ids?.length && blocks.length, name);
    for (const id of ids) references.add(id);
    for (let i = 0; i < blocks.length; i += 2) {
      const id = blocks[i];
      assert.ok(!texts.has(id), id);
      assert.equal(sha256(blocks[i + 1].replace(/\n+$/, "")).slice(0, 12), id);
      texts.add(id);
    }
  }
  assert.deepEqual(texts, references);
});

function checkToolchainNotices(dependencies) {
  const text = fs.readFileSync(path.join(REPO_ROOT, "scripts", "build", "packaging", "TOOLCHAIN-NOTICES.txt"), "utf8");
  assert.ok(dependencies.endsWith(`~~~~text\n${text}~~~~\n`));
  assert.match(dependencies, /适用于按首发工具链核定的分发包/);
  for (const label of [
    "addr2line 0.27.1", "gimli 0.34.0", "memchr 2.8.3", "object 0.39.1",
    "rustc-demangle 0.1.28", "compiler-builtins", "libunwind", "musl 1.2.6",
  ]) assert.ok(text.includes(label), label);
}

test("package requires regular UTF-8 notice files with intact fences", (t) => {
  const { dependenciesText } = require("../../scripts/build/package.js");
  const generate = () => dependenciesText({ members: [] }, "0".repeat(64), "linux");
  const lstat = fs.lstatSync;
  const read = fs.readFileSync;
  for (const name of ["THIRD-PARTY-NOTICES.txt", "TOOLCHAIN-NOTICES.txt"]) {
    const file = path.join(REPO_ROOT, "scripts", "build", "packaging", name);
    for (const entry of [undefined, { isFile: () => false }]) {
      const mock = t.mock.method(fs, "lstatSync", (p, ...args) => p === file ? entry : lstat(p, ...args));
      assert.throws(generate, /missing or non-regular notice file/);
      mock.mock.restore();
    }
    for (const bytes of [Buffer.from(" \n"), Buffer.from("incomplete"), Buffer.from("~~~~\n"), Buffer.of(255, 10)]) {
      const mock = t.mock.method(fs, "readFileSync", (p, ...args) => p === file ? bytes : read(p, ...args));
      assert.throws(generate, /invalid notice file|encoded data was not valid/);
      mock.mock.restore();
    }
  }
});

test("development notices describe the actual target and fail closed on missing attribution", (t) => {
  const { dependenciesText } = require("../../scripts/build/package.js");
  const generate = (platform, settings) => dependenciesText({ members: [] }, "0".repeat(64), platform, settings);
  const windowsGnu = "x86_64-pc-windows-gnu";
  const msvc = "x86_64-pc-windows-msvc";
  const imports = { directImports: ["kernel32.dll", "VCRUNTIME140.dll", "KERNEL32.dll"], delayedImports: ["WS2_32.dll"] };
  const inspections = { "nexcab.exe": imports, "nexcabd.exe": { ...imports, delayedImports: [] } };
  const native = generate("windows", { target: msvc, cross: false, crt: "static" });
  assert.equal(native, generate("windows"));
  assert.match(native, /由打包器原生构建的两个程序静态链接 Visual C\+\+/);
  assert.match(native, /MSVC 14\.44\.35207[\s\S]*Windows SDK 10\.0\.26100\.0/);
  checkToolchainNotices(native);
  const dynamic = generate("windows", { target: msvc, cross: true, crt: "dynamic", inspections });
  assert.match(dynamic, /cargo-xwin 交叉构建，使用 MSVC 动态 CRT/);
  assert.match(generate("windows", { target: msvc, cross: false, crt: "dynamic", inspections }),
    /由打包器原生构建，使用 MSVC 动态 CRT/);
  assert.match(dynamic, /nexcab\.exe 普通导入：kernel32\.dll, vcruntime140\.dll\n  延迟导入：ws2_32\.dll/);
  assert.match(dynamic, /nexcabd\.exe 普通导入：kernel32\.dll, vcruntime140\.dll\n  延迟导入：无/);
  assert.doesNotMatch(dynamic, /静态链接 Visual C\+\+|静态通用 C 运行库/);
  const staticImports = { directImports: ["KERNEL32.dll"], delayedImports: [] };
  const staticInspections = { "nexcab.exe": staticImports, "nexcabd.exe": staticImports };
  const crossStatic = generate("windows", { target: msvc, cross: true, crt: "static", inspections: staticInspections });
  assert.match(crossStatic, /cargo-xwin 交叉构建两个程序，静态链接 Visual C\+\+/);
  assert.match(crossStatic, /静态通用 C 运行库（UCRT）/);
  const external = generate("windows", { target: null, cross: true, inspections: staticInspections });
  assert.match(external, /两个程序从 --bin-dir 导入/);
  assert.match(external, /打包源码的\s+`Cargo.lock` 的 SHA-256/);
  assert.doesNotMatch(external, /静态链接 Visual C\+\+|静态通用 C 运行库/);
  for (const notice of [dynamic, crossStatic, external]) {
    assert.doesNotMatch(notice, /14\.44\.35207|10\.0\.26100\.0|由打包器原生构建/);
    assert.match(notice, /Copyright The Rust Project Developers/);
    assert.match(notice, /=== 288ceccbec5d ===\nCopyright/);
  }
  for (const notice of [crossStatic, external]) {
    assert.match(notice, /nexcab\.exe 普通导入：kernel32\.dll\n  延迟导入：无/);
  }
  assert.match(generate("linux", { target: "x86_64-unknown-linux-gnu" }), /此开发包使用 Linux GNU 目标/);

  const read = fs.readFileSync;
  const toolchain = path.join(REPO_ROOT, "scripts", "build", "packaging", "TOOLCHAIN-NOTICES.txt");
  const content = read(toolchain, "utf8");
  for (const marker of ["Windows MSVC 目标", "=== 288ceccbec5d ==="]) {
    const mock = t.mock.method(fs, "readFileSync", (file, ...args) => file === toolchain ?
      Buffer.from(content.replace(marker, "invalid marker")) : read(file, ...args));
    assert.throws(() => generate("windows", { target: msvc, crt: "dynamic", inspections }), /missing Windows MSVC section/);
    mock.mock.restore();
  }
  const lstat = fs.lstatSync;
  const mingw = path.join(path.dirname(toolchain), "MINGW-NOTICES.txt");
  const windows = generate("windows", { target: windowsGnu, inspections });
  assert.match(windows, /由打包器交叉构建，使用 GNU\/MinGW-w64 目标/);
  assert.ok(windows.includes(read(mingw, "utf8")));
  assert.match(windows, /MinGW-w64 runtime licensing/);
  assert.match(windows, /mingw-w64-libraries\/winpthreads\/COPYING/);
  assert.match(windows, /x86_64-pc-windows-gnu   Rust 1\.100\.0/);
  assert.doesNotMatch(windows, /Windows MSVC 目标|静态链接 Visual C\+\+/);
  assert.doesNotMatch(dynamic, /MinGW-w64 runtime licensing/);
  t.mock.method(fs, "lstatSync", (file, ...args) => file === mingw ? undefined : lstat(file, ...args));
  assert.throws(() => generate("windows", { target: windowsGnu, inspections }), /missing or non-regular notice file: MINGW/);
});

function checkReadmeInstallGuidance(readme) {
  assert.match(readme, /请使用同一安装包 `bin\/` 中的 `nexcab` 命令行程序和 `nexcabd` 守护进程/);
  assert.match(readme, /^## 安装\n\n首次安装请使用全新的程序和数据目录。/m);
  assert.match(readme, /开发原型和候选版（RC）请继续使用各自隔离的程序和数据目录/);
  assert.match(readme, /`<home>\/logs\/nexcabd\.log`/);
  assert.ok(readme.includes("`docs/guides/2026-12-24-首次部署与安装指南.md`"));
  assert.ok(readme.includes("`docs/guides/2026-12-24-升级迁移与恢复指南.md`"));
}

test("linux package verifies and lists exact file digests, sizes and modes", async () => {
  const work = makeTempDir("package-linux");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const verified = verifyArchive(archive, ["--platform", "linux", "--arch", "x86_64"]);
  if (verified.status !== 0) {
    throw new Error(`verify failed: ${verified.stderr}`);
  }
  const extract = extractArchive(archive, path.join(work, "extract"));
  for (const script of ["install.sh", "uninstall.sh"]) {
    const env = { ...process.env, HOME: path.join(work, "unused-home") };
    const help = ["-h", "--help"].map((flag) => {
      const result = run("bash", [path.join(extract, script), flag], { env });
      assert.equal(result.status, 0, `${script} ${flag}: ${result.stderr}`);
      assert.equal(result.stderr, "");
      assert.ok(result.stdout.startsWith(`Usage: ${script} `));
      assert.match(result.stdout, /--no-service/);
      return result.stdout;
    });
    assert.equal(help[0], help[1]);
    if (script === "install.sh") {
      assert.match(help[0], /--enable-now/);
      assert.match(help[0], /--expected-sha256/);
      assert.match(help[0], /--home.*NEXCAB_HOME.*\$HOME\/\.nexcab/);
      assert.doesNotMatch(help[0], /--start\b/);
    }
    assert.ok(!fs.existsSync(env.HOME));
  }
  const manifest = readManifest(extract);
  assert.equal(manifest.version, WORKSPACE_VERSION);
  const entries = await readTarGz(fs.readFileSync(archive));
  assert.ok(entries.length > 0);
  for (const entry of entries) {
    assert.equal(entry.mtime.toISOString(), "2025-01-01T00:00:00.000Z", entry.name);
  }
  const dependencies = fs.readFileSync(path.join(extract, "DEPENDENCIES.md"), "utf8");
  const readme = fs.readFileSync(path.join(extract, "README.md"), "utf8");
  assert.match(readme, /`--home`.*`NEXCAB_HOME`.*`\$HOME\/\.nexcab`/);
  assert.match(readme, /^"\$HOME\/\.local\/lib\/nexcab\/bin\/nexcabd"$/m);
  assert.match(readme, /独立受信渠道.*SHA-256[\s\S]*sha256sum -c -[\s\S]*tar -xzf[\s\S]*\.\/install\.sh --archive .*--expected-sha256 .*--no-service/);
  assert.match(readme, /仅使用其解包树校验与安装，不读取或比较执行目录/);
  assert.doesNotMatch(readme, /逐文件比对当前脚本目录|无写入|\.ps1\b/);
  assert.match(readme, /\.\/bin\/nexcab update --archive .*--expected-sha256[\s\S]*\.\/bin\/nexcab update --status/);
  assert.match(readme, /`--restore`[\s\S]*--restore-prefix` 和 `--restore-home/);
  assert.match(readme, /\/bin\/nexcab" status[\s\S]*diagnose\.sh[\s\S]*卸载保留 home/);
  assert.match(readme, /相同且非空的 `XDG_RUNTIME_DIR`[\s\S]*`nexcab\/admin\.sock` 的完整路径最多 107 字节/);
  assert.match(readme, /`TMPDIR` 指定较短的私有临时目录/);
  checkReadmeInstallGuidance(readme);
  assert.match(dependencies, /取决于实际构建目标及链接方式[\s\S]*musl 静态链接[\s\S]*安装与卸载使用 Bash 和 `flock`/);
  checkToolchainNotices(dependencies);
  assert.match(dependencies, /离线升级和恢复均无需安装 Node\.js、npm、Python 或 Rust 工具链/);
  assert.doesNotMatch(dependencies, /glibc|Koffi/);
  assert.match(dependencies, /russh 0\.66\.2 .*Apache-2\.0/);
  assert.match(dependencies, /Apache License[\s\S]*END OF TERMS AND CONDITIONS/);
  assert.match(dependencies, /aws-lc-sys .*aws-lc\/third_party\/fiat\/LICENSE=/);
  assert.match(dependencies, /unicode-ident .*LICENSE-UNICODE=/);
  assert.ok(dependencies.includes(fs.readFileSync(path.join(REPO_ROOT, "scripts", "build", "packaging", "THIRD-PARTY-NOTICES.txt"), "utf8")));
  if (!dependencies.includes("- `nexcab-daemon`") || dependencies.includes("path+file:")) {
    throw new Error("workspace members must be package names without local paths");
  }
  assert.deepEqual(manifest.license, { file: "LICENSE", spdx: "MIT" });
  assert.deepEqual(fs.readFileSync(path.join(extract, "LICENSE")),
    fs.readFileSync(path.join(REPO_ROOT, "LICENSE")));
  if (manifest.platform !== "linux" || manifest.arch !== "x86_64") {
    throw new Error("manifest platform/arch mismatch");
  }
  const expectedNames = new Set([
    "bin/nexcab",
    "bin/nexcabd",
    "common.sh",
    "install.sh",
    "uninstall.sh",
    "nexcab-service.sh",
    "diagnose.sh",
    "README.md",
    "DEPENDENCIES.md",
    "LICENSE",
  ]);
  const listed = new Set(manifest.files.map((entry) => entry.path));
  assert.deepEqual(listed, expectedNames);
  assert.deepEqual(new Set(entries.map((entry) => entry.name)), new Set([
    ...expectedNames, "bin/", "manifest.json", "SHA256SUMS",
  ]));
  assert.equal(entries.length, expectedNames.size + 3);
  for (const entry of manifest.files) {
    const full = path.join(extract, entry.path);
    const data = fs.readFileSync(full);
    if (data.length !== entry.size) {
      throw new Error(`size mismatch for ${entry.path}`);
    }
    if (sha256(data) !== entry.sha256) {
      throw new Error(`digest mismatch for ${entry.path}`);
    }
    const stat = fs.statSync(full);
    const mode = (stat.mode & 0o7777).toString(8).padStart(4, "0");
    if (mode !== entry.mode) {
      throw new Error(`mode mismatch for ${entry.path}: ${mode} != ${entry.mode}`);
    }
    if (entry.path.startsWith("bin/") && entry.mode !== "0755") {
      throw new Error(`binaries must be 0755: ${entry.path}`);
    }
    if (entry.path.endsWith(".sh") && entry.mode !== "0755") {
      throw new Error(`scripts must be 0755: ${entry.path}`);
    }
  }
  // The external digest file must match the archive bytes.
  const digest = fs.readFileSync(`${archive}.sha256`, "utf8").trim().split(/\s+/)[0];
  if (digest !== sha256(fs.readFileSync(archive))) {
    throw new Error("external sha256 mismatch");
  }
});

test("tampered archives are rejected by the verifier", async () => {
  const work = makeTempDir("package-tamper");
  const archive = copyLinuxPackage(path.join(work, "dist"));

  // 1. Corrupted bytes with a recomputed external digest still fail to decode.
  const corrupted = path.join(work, "corrupted.tar.gz");
  const bytes = fs.readFileSync(archive);
  const flipped = Buffer.from(bytes);
  flipped[flipped.length - 100] ^= 0xff;
  fs.writeFileSync(corrupted, flipped);
  writeExternalDigest(corrupted);
  let result = verifyArchive(corrupted);
  if (result.status === 0) throw new Error("corrupted archive was accepted");

  // 2. Mutated manifest content (the recorded size disagrees with the file).
  const manifestExtract = path.join(work, "manifest-extract");
  extractArchive(archive, manifestExtract);
  const manifestPath = path.join(manifestExtract, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  manifest.files[0].size += 1;
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  const manifestTampered = await rearchiveFixture(manifestExtract, path.join(work, "tampered-manifest.tar.gz"));
  result = verifyArchive(manifestTampered);
  if (result.status === 0) throw new Error("manifest-tampered archive was accepted");
  assert.match(result.stderr, /manifest size mismatch/);

  // 3. Path escape entry.
  const escapeArchive = path.join(work, "escape.tar.gz");
  fs.writeFileSync(escapeArchive, await writeTarGz([
    { name: "../evil", mode: 0o644, data: Buffer.from("evil") },
  ]));
  writeExternalDigest(escapeArchive);
  result = verifyArchive(escapeArchive);
  if (result.status === 0) throw new Error("path-escape archive was accepted");
  assert.match(result.stderr, /unsafe path/);

  // 4. Duplicate entries.
  const dupArchive = path.join(work, "duplicate.tar.gz");
  const duplicate = { name: "manifest.json", mode: 0o644, data: Buffer.from("{}") };
  fs.writeFileSync(dupArchive, await writeTarGz([duplicate, duplicate]));
  writeExternalDigest(dupArchive);
  result = verifyArchive(dupArchive);
  if (result.status === 0) throw new Error("duplicate-entry archive was accepted");
  assert.match(result.stderr, /duplicate entry/);

  // 5. Wrong architecture expectation.
  result = verifyArchive(archive, ["--platform", "linux", "--arch", "aarch64"]);
  if (result.status === 0) throw new Error("wrong-arch verification was accepted");

  // 6. Missing manifest file.
  const missingExtract = path.join(work, "missing-extract");
  extractArchive(archive, missingExtract);
  fs.rmSync(path.join(missingExtract, "bin", "nexcab"));
  const missingArchive = await rearchiveFixture(missingExtract, path.join(work, "missing-file.tar.gz"));
  result = verifyArchive(missingArchive);
  if (result.status === 0) throw new Error("missing-file archive was accepted");
  assert.match(result.stderr, /manifest file missing from archive: bin\/nexcab/);

  // 7. Unexpected symlink entry.
  const linkArchive = path.join(work, "symlink.tar.gz");
  fs.writeFileSync(linkArchive, await writeTarGz([
    { name: "escape-link", mode: 0o777, type: "symlink", linkname: "/etc/passwd" },
  ]));
  writeExternalDigest(linkArchive);
  result = verifyArchive(linkArchive);
  if (result.status === 0) throw new Error("symlink archive was accepted");
  assert.match(result.stderr, /archive contains a symlink/);
});

test("Linux foreground and installed service share the same default node and CLI home", async (t) => {
  const work = makeTempDir("default-home");
  const root = path.join(work, "user home");
  const home = path.join(root, ".nexcab");
  const runtime = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  const stub = makeSystemctlStub(work, "stub", path.join(work, "systemctl.log"));
  const env = {
    ...process.env, HOME: root, NEXCAB_HOME: undefined, XDG_CONFIG_HOME: path.join(root, ".config"),
    XDG_RUNTIME_DIR: runtime, PATH: `${stub}:${process.env.PATH}`,
  };
  prepareRuntime(runtime);
  const extract = extractArchive(copyLinuxPackage(path.join(work, "dist")), path.join(work, "extract"));
  await prepareHome(home);
  const direct = startDaemon(t, extract, undefined, runtime, env);
  const status = await waitForStatus(extract, runtime, env);
  assert.equal(status.status, 0, status.stderr);
  const nodeId = /node_id: ([0-9a-f]{64})/.exec(status.stdout)?.[1];
  assert.ok(nodeId);
  const alias = runInstalledCli(extract, runtime, ["node", "alias", nodeId, "local-node"], env);
  assert.equal(alias.status, 0, alias.stderr);
  const group = path.join(work, "web.toml");
  fs.writeFileSync(group, `visibility = "local"
[[entries]]
id = "home-api"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/"
`);
  const added = runInstalledCli(extract, runtime, ["service", "add", group], env);
  assert.equal(added.status, 0, added.stderr);
  const blocked = install({ extractDir: extract, args: [], env });
  assert.notEqual(blocked.status, 0);
  assert.match(blocked.stderr, /running instance holds the home lock/);
  assert.equal(await stopDaemon(direct), 0);

  assert.equal(fs.existsSync(path.join(home, "aliases.toml")), false);
  assert.equal(fs.existsSync(path.join(home, "aliases.lock")), false);
  const files = ["identity/node_key", "config.toml", "services/web.toml"];
  const digests = () => files.map((file) => sha256(fs.readFileSync(path.join(home, file))));
  const before = digests();
  const db = path.join(home, "data", "nexcab.sqlite");
  const inode = fs.statSync(db).ino;
  const installed = install({ extractDir: extract, args: [], env });
  assert.equal(installed.status, 0, installed.stderr);
  const program = path.join(root, ".local", "lib", "nexcab");
  const unitPath = path.join(env.XDG_CONFIG_HOME, "systemd", "user", "nexcab.service");
  const unit = fs.readFileSync(unitPath, "utf8").split("\n");
  assert.ok(unit.includes(`ExecStart="${program}/bin/nexcabd" --home "${home}"`));
  assert.ok(unit.includes(`Environment=NEXCAB_HOME="${home}"`));
  const managed = startDaemon(t, program, home, runtime, { ...env, NEXCAB_HOME: home });
  const again = await waitForStatus(program, runtime, env);
  assert.equal(again.status, 0, again.stderr);
  assert.ok(again.stdout.includes(`node_id: ${nodeId}`));
  const lookup = runInstalledCli(program, runtime, ["node", "alias", "LOCAL-node"], {
    ...env, NEXCAB_HOME: path.join(root, "unused-cli-home"),
  });
  assert.equal(lookup.status, 0, lookup.stderr);
  assert.equal(lookup.stdout.trim(), "alias: local-node node_id: " + nodeId);
  assert.equal(fs.existsSync(path.join(root, "unused-cli-home")), false);
  const service = runInstalledCli(program, runtime, ["service", "list", "web"], env);
  assert.equal(service.status, 0, service.stderr);
  assert.match(service.stdout, /home-api/);
  assert.equal(await stopDaemon(managed), 0);
  const removed = run("bash", [path.join(extract, "uninstall.sh")], { env });
  assert.equal(removed.status, 0, removed.stderr);
  assert.equal(fs.existsSync(program), false);
  assert.equal(fs.existsSync(unitPath), false);
  assert.deepEqual(digests(), before);
  assert.equal(fs.statSync(db).ino, inode);
});

test("Linux prefix is independent of home and maintenance follows the install record", () => {
  const work = makeTempDir("home-precedence");
  const extract = extractArchive(copyLinuxPackage(path.join(work, "dist")), path.join(work, "extract"));
  const stub = makeSystemctlStub(work, "stub", path.join(work, "systemctl.log"));
  const overlap = path.join(work, ".nexcab");
  const refused = install({
    extractDir: extract, args: ["--prefix", overlap, "--no-service"],
    env: { HOME: work, NEXCAB_HOME: undefined },
  });
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /home overlaps/);
  assert.equal(fs.existsSync(overlap), false);
  for (const [label, variable, explicit, expected] of [
    ["unset", undefined, undefined, ".nexcab"],
    ["empty", "", undefined, ".nexcab"],
    ["environment", "env home", undefined, "env home"],
    ["option", "env home", "custom home", "custom home"],
  ]) {
    const root = path.join(work, label);
    fs.mkdirSync(root);
    const home = path.join(root, expected);
    const prefix = path.join(root, "programs");
    const args = ["--prefix", prefix];
    const env = {
      ...process.env, HOME: root, NEXCAB_HOME: variable && path.join(root, variable),
      XDG_CONFIG_HOME: path.join(root, "config"), XDG_RUNTIME_DIR: path.join(root, "run"),
      PATH: `${stub}:${process.env.PATH}`,
    };
    const installed = install({
      extractDir: extract, env,
      args: explicit ? [...args, "--home", path.join(root, explicit)] : args,
    });
    assert.equal(installed.status, 0, installed.stderr);
    assert.ok(installed.stdout.includes(`--home '${home}'`));
    assert.equal(fs.existsSync(home), false);
    assert.deepEqual(fs.readdirSync(prefix), ["lib"]);
    const program = path.join(prefix, "lib", "nexcab");
    const record = fs.readFileSync(path.join(program, ".nexcab-install.env"), "utf8").split("\n");
    assert.ok(record.includes(`NEXCAB_PREFIX='${prefix}'`));
    assert.ok(record.includes(`NEXCAB_HOME='${home}'`));
    const unit = fs.readFileSync(path.join(env.XDG_CONFIG_HOME, "systemd", "user", "nexcab.service"), "utf8").split("\n");
    assert.ok(unit.includes(`ExecStart="${program}/bin/nexcabd" --home "${home}"`));
    assert.ok(unit.includes(`Environment=NEXCAB_HOME="${home}"`));

    const other = path.join(root, "other");
    const changed = { env: { ...env, NEXCAB_HOME: other } };
    const service = run("bash", [path.join(program, "service", "nexcab-service.sh"), "start"], changed);
    assert.equal(service.status, 0, service.stderr);
    const diagnosis = run("bash", [path.join(program, "service", "diagnose.sh")], changed);
    assert.equal(diagnosis.status, 0, diagnosis.stderr);
    assert.ok(diagnosis.stdout.split("\n").includes(`home: ${home}`));
    const remove = [path.join(extract, "uninstall.sh"), ...args];
    const mismatch = run("bash", [...remove, "--home", other], changed);
    assert.notEqual(mismatch.status, 0);
    assert.match(mismatch.stderr, /installation roots do not match/);
    const removed = run("bash", remove, changed);
    assert.equal(removed.status, 0, removed.stderr);
    assert.equal(fs.existsSync(program), false);
    assert.equal(fs.existsSync(other), false);
  }
});

test("Linux rejects unusable home and unit paths before creating installation files", () => {
  const work = makeTempDir("invalid-home");
  const extract = extractArchive(copyLinuxPackage(path.join(work, "dist")), path.join(work, "extract"));
  const root = path.join(work, "user");
  const prefix = path.join(root, ".local");
  const home = path.join(root, ".nexcab");
  const config = path.join(root, ".config");
  const file = path.join(root, "file");
  const data = path.join(root, "bad-data");
  fs.mkdirSync(data, { recursive: true });
  fs.writeFileSync(file, "keep");
  fs.writeFileSync(path.join(data, "data"), "keep");
  const env = { HOME: root, NEXCAB_HOME: undefined, XDG_CONFIG_HOME: config };
  const reject = (overrides, message) => {
    const result = install({ extractDir: extract, args: [], env: { ...env, ...overrides } });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, message);
    assert.equal(fs.existsSync(prefix), false);
    assert.equal(fs.existsSync(home), false);
    assert.equal(fs.existsSync(config), false);
  };
  for (const invalid of [file, path.join(file, "child"), data]) {
    reject({ NEXCAB_HOME: invalid }, /non-directory/);
  }
  assert.equal(fs.readFileSync(file, "utf8"), "keep");
  assert.equal(fs.readFileSync(path.join(data, "data"), "utf8"), "keep");
  reject({ XDG_CONFIG_HOME: home }, /unit overlaps home/);
  const link = path.join(root, "config-link");
  fs.symlinkSync(home, link);
  reject({ XDG_CONFIG_HOME: link }, /unit overlaps home/);
  for (const suffix of ["%u", 'a"b', "a\\b", "${USER}", "$$"]) {
    reject({ NEXCAB_HOME: path.join(root, suffix) }, /systemd unit/);
  }
  const custom = path.join(root, "100% local");
  const result = install({ extractDir: extract, args: ["--no-service"], env: { ...env, NEXCAB_HOME: custom } });
  assert.equal(result.status, 0, result.stderr);
  const record = path.join(prefix, "lib", "nexcab", ".nexcab-install.env");
  assert.ok(fs.readFileSync(record, "utf8").split("\n").includes(`NEXCAB_HOME='${custom}'`));
  assert.equal(fs.existsSync(custom), false);
});

test("install, daemon lifecycle, reinstall, version conflict and uninstall", async (t) => {
  const work = makeTempDir("install-linux");
  const homeRoot = path.join(work, "user home");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix with spaces 目录");
  const home = path.join(homeRoot, "数据 home");
  const runtimeDir = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  prepareRuntime(runtimeDir);

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  await prepareHome(home);
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (installed.status !== 0) {
    throw new Error(`install failed: ${installed.stderr}`);
  }
  const installDir = path.join(prefix, "lib", "nexcab");
  const cliVersionLine = run(path.join(installDir, "bin", "nexcab"), ["--version"]).stdout.trim();
  const daemonVersionLine = run(path.join(installDir, "bin", "nexcabd"), ["--version"]).stdout.trim();
  if (!cliVersionLine || !daemonVersionLine) {
    throw new Error("installed binaries do not run");
  }
  const versionOf = (line) => line.split(" ").slice(1).join(" ");
  if (versionOf(cliVersionLine) !== versionOf(daemonVersionLine)) {
    throw new Error(`cli and daemon versions differ: ${cliVersionLine} vs ${daemonVersionLine}`);
  }

  const identityPath = path.join(home, "identity", "node_key");
  const nodeIdOf = (text) => {
    const match = /node_id: ([0-9a-f]{64})/.exec(text);
    return match ? match[1] : null;
  };
  const firstDaemon = startDaemon(t, installDir, home, runtimeDir);
  const status = await waitForStatus(installDir, runtimeDir);
  if (status.status !== 0) {
    throw new Error(`daemon status failed: ${status.stderr}`);
  }
  if (!status.stdout.includes("schema_version: 1")) {
    throw new Error(`unexpected status output: ${status.stdout}`);
  }
  if (!status.stdout.includes(versionOf(cliVersionLine))) {
    throw new Error(`software_version mismatch: ${status.stdout}`);
  }
  const firstNodeId = nodeIdOf(status.stdout);
  if (!firstNodeId) {
    throw new Error(`status carried no node id: ${status.stdout}`);
  }
  if (!fs.existsSync(path.join(home, "logs", "nexcabd.log"))) {
    throw new Error("daemon log file was not created");
  }
  const identityDigest = sha256(fs.readFileSync(identityPath));
  const stopCode = await stopDaemon(firstDaemon);
  if (stopCode !== 0) throw new Error(`daemon stop exit ${stopCode}`);
  const afterStop = runInstalledCli(installDir, runtimeDir, ["status"]);
  if (afterStop.status !== 3) {
    throw new Error("endpoint was not released after stop");
  }

  // Restart proves the recorded identity and storage are reused.
  const secondDaemon = startDaemon(t, installDir, home, runtimeDir);
  const secondStatus = await waitForStatus(installDir, runtimeDir);
  if (secondStatus.status !== 0) {
    throw new Error(`restart status failed: ${secondStatus.stderr}`);
  }
  if (nodeIdOf(secondStatus.stdout) !== firstNodeId) {
    throw new Error(`restart changed the node id: ${secondStatus.stdout}`);
  }
  await stopDaemon(secondDaemon);

  // Same-version reinstall is stable and does not touch home data.
  const reinstall = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (reinstall.status !== 0) {
    throw new Error(`same-version reinstall failed: ${reinstall.stderr}`);
  }
  if (sha256(fs.readFileSync(identityPath)) !== identityDigest) {
    throw new Error("reinstall changed the home identity");
  }

  // A different version is refused and leaves everything in place.
  const otherArchive = buildLinuxPackage(path.join(work, "dist-other"), "0.2.0");
  const otherExtract = extractArchive(otherArchive, path.join(work, "extract-other"));
  const conflict = install({
    extractDir: otherExtract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (conflict.status === 0) {
    throw new Error("cross-version install was accepted");
  }
  if (!conflict.stderr.includes("upgrade")) {
    throw new Error(`cross-version refusal lacks guidance: ${conflict.stderr}`);
  }
  if (sha256(fs.readFileSync(identityPath)) !== identityDigest) {
    throw new Error("cross-version attempt changed the home identity");
  }
  const stillWorks = runInstalledCli(installDir, runtimeDir, ["--version"]);
  if (stillWorks.status !== 0) {
    throw new Error("original installation stopped working after a refused upgrade");
  }

  // Uninstall twice: idempotent, program-only removal, home preserved.
  const uninstallScript = path.join(extract, "uninstall.sh");
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const uninstall = run(
      "bash",
      [uninstallScript, "--prefix", prefix, "--home", home],
      { env: { HOME: homeRoot } },
    );
    if (uninstall.status !== 0) {
      throw new Error(`uninstall attempt ${attempt + 1} failed: ${uninstall.stderr}`);
    }
    if (attempt === 0 && fs.existsSync(installDir)) {
      throw new Error("program directory survived the first uninstall");
    }
  }
  for (const preserved of ["identity", "config.toml", "data", "logs", "services"]) {
    if (!fs.existsSync(path.join(home, preserved))) {
      throw new Error(`uninstall removed preserved home entry: ${preserved}`);
    }
  }

  // Reinstall and confirm the original identity is recoverable.
  const reinstallAfterUninstall = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (reinstallAfterUninstall.status !== 0) {
    throw new Error(`reinstall after uninstall failed: ${reinstallAfterUninstall.stderr}`);
  }
  const thirdDaemon = startDaemon(t, installDir, home, runtimeDir);
  const thirdStatus = await waitForStatus(installDir, runtimeDir);
  if (thirdStatus.status !== 0) {
    throw new Error(`reinstall status failed: ${thirdStatus.stderr}`);
  }
  if (nodeIdOf(thirdStatus.stdout) !== firstNodeId) {
    throw new Error(`identity was not recovered: ${thirdStatus.stdout}`);
  }
  await stopDaemon(thirdDaemon);
});

test("pre-existing foreign program directory is refused", () => {
  const work = makeTempDir("install-foreign");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const foreign = path.join(prefix, "lib", "nexcab");
  fs.mkdirSync(foreign, { recursive: true });
  fs.writeFileSync(path.join(foreign, "unrelated"), "data");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const result = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", path.join(homeRoot, "home"), "--no-service"],
    env: { HOME: homeRoot },
  });
  if (result.status === 0) {
    throw new Error("install overwrote a foreign program directory");
  }
  if (!fs.existsSync(path.join(foreign, "unrelated"))) {
    throw new Error("foreign program directory contents were removed");
  }
});

test("diagnostics never print synthetic sensitive sentinels", async (t) => {
  const work = makeTempDir("install-diagnose");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const runtimeDir = fs.mkdtempSync(path.join(TMP_ROOT, "r-"));
  prepareRuntime(runtimeDir);
  await prepareHome(home);
  const sentinel = "SENTINEL-TOKEN-DO-NOT-PRINT-9f2c4a";

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (installed.status !== 0) throw new Error(`install failed: ${installed.stderr}`);
  const installDir = path.join(prefix, "lib", "nexcab");

  // Plant sentinel material in the log and config, plus a sentinel file name.
  // The daemon enforces private directories, so mirror its permissions.
  fs.mkdirSync(path.join(home, "logs"), { recursive: true });
  fs.chmodSync(path.join(home, "logs"), 0o700);
  fs.appendFileSync(path.join(home, "logs", "nexcabd.log"), `\n123 INFO ${sentinel}\n`);
  fs.appendFileSync(path.join(home, "config.toml"), `\n# ${sentinel}\n`);
  fs.writeFileSync(path.join(home, "logs", `${sentinel}.log`), "x");

  const daemon = startDaemon(t, installDir, home, runtimeDir);
  const status = await waitForStatus(installDir, runtimeDir);
  if (status.status !== 0) throw new Error(`daemon status failed: ${status.stderr}`);
  const diagnose = run(
    "bash",
    [path.join(installDir, "service", "diagnose.sh")],
    { env: { HOME: homeRoot, XDG_RUNTIME_DIR: runtimeDir } },
  );
  await stopDaemon(daemon);
  if (diagnose.status !== 0) {
    throw new Error(`diagnose failed: ${diagnose.stderr}`);
  }
  const output = diagnose.stdout + diagnose.stderr;
  if (output.includes(sentinel)) {
    throw new Error("diagnose output leaked the synthetic sentinel");
  }
  if (!output.includes("diagnostics complete")) {
    throw new Error("diagnose output is incomplete");
  }
});

test("service unit content and systemctl stub interactions", async () => {
  const work = makeTempDir("install-unit");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const configHome = path.join(work, "config");
  fs.mkdirSync(configHome, { recursive: true });
  await prepareHome(home);

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home],
    env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome },
  });
  if (installed.status !== 0) throw new Error(`install failed: ${installed.stderr}`);
  const installDir = path.join(prefix, "lib", "nexcab");
  const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
  if (!fs.existsSync(unitPath)) {
    throw new Error("service unit was not written");
  }
  const unit = fs.readFileSync(unitPath, "utf8");
  const required = [
    `ExecStart="${installDir}/bin/nexcabd" --home "${home}"`,
    "Environment=XDG_RUNTIME_DIR=%t",
    `Environment=NEXCAB_HOME="${home}"`,
    "Restart=on-failure",
    "RestartSec=5",
    "StartLimitBurst=5",
    "StartLimitIntervalSec=60",
    "# Managed by the nexcab installer",
  ];
  for (const fragment of required) {
    if (!unit.includes(fragment)) {
      throw new Error(`unit is missing: ${fragment}`);
    }
  }
  const unitSection = unit.split("[Unit]")[1]?.split("[Service]")[0];
  for (const key of ["StartLimitBurst=5", "StartLimitIntervalSec=60"]) {
    if (!unitSection?.split("\n").includes(key)) {
      throw new Error("start rate limits must be set in [Unit]");
    }
  }
  if (/linger|sudo|root/i.test(unit)) {
    throw new Error("unit references privilege escalation or linger");
  }

  // A stub systemctl records invocations; the service script must route
  // start/stop/status/enable/disable through `systemctl --user`.
  const stubDir = path.join(work, "stub");
  fs.mkdirSync(stubDir, { recursive: true });
  const logPath = path.join(work, "systemctl.log");
  fs.writeFileSync(
    path.join(stubDir, "systemctl"),
    `#!/bin/sh\nprintf '%s\\n' "$*" >> "${logPath}"\nexit 0\n`,
    { mode: 0o755 },
  );
  const runtimeDir = path.join(work, "runtime");
  prepareRuntime(runtimeDir);
  const stubEnv = {
    HOME: homeRoot,
    XDG_CONFIG_HOME: configHome,
    XDG_RUNTIME_DIR: runtimeDir,
    PATH: `${stubDir}:${process.env.PATH}`,
  };
  const removed = run("bash", [path.join(installDir, "service", "nexcab-service.sh"), "diagnose"], { env: stubEnv });
  assert.equal(removed.status, 1);
  assert.match(removed.stderr, /unknown action: diagnose/);
  assert.equal(removed.stdout, "");
  assert.equal(readStubLog(logPath), "");
  for (const action of ["status", "enable", "disable", "start", "stop"]) {
    const result = run(
      "bash",
      [path.join(installDir, "service", "nexcab-service.sh"), action],
      { env: stubEnv },
    );
    if (result.status !== 0) {
      throw new Error(`service ${action} failed with the stub: ${result.stderr}`);
    }
  }
  const calls = fs.readFileSync(logPath, "utf8");
  for (const expected of [
    "--user is-system-running",
    "--user status nexcab.service",
    "--user enable nexcab.service",
    "--user disable nexcab.service",
    "--user daemon-reload",
    "--user start nexcab.service",
    "--user stop nexcab.service",
  ]) {
    if (!calls.includes(expected)) {
      throw new Error(`stub systemctl did not record: ${expected}\n${calls}`);
    }
  }

  // Without a usable systemd user manager, --enable-now must fail without sudo.
  const work2 = makeTempDir("install-start-fail");
  const homeRoot2 = path.join(work2, "user");
  fs.mkdirSync(homeRoot2, { recursive: true });
  const archive2 = copyLinuxPackage(path.join(work2, "dist"));
  const extract2 = extractArchive(archive2, path.join(work2, "extract"));
  const failEnv = {
    HOME: homeRoot2,
    PATH: "/usr/bin:/bin", // no systemctl in a bare PATH is not guaranteed; use a failing stub instead
  };
  const failingStub = path.join(work2, "stub");
  fs.mkdirSync(failingStub, { recursive: true });
  fs.writeFileSync(
    path.join(failingStub, "systemctl"),
    "#!/bin/sh\nexit 1\n",
    { mode: 0o755 },
  );
  const args = [
    path.join(extract2, "install.sh"),
    "--prefix",
    path.join(homeRoot2, "prefix"),
    "--home",
    path.join(homeRoot2, "home"),
  ];
  const env = { ...failEnv, PATH: `${failingStub}:${failEnv.PATH}` };
  const removedFlag = run("bash", [...args, "--start"], { env });
  assert.equal(removedFlag.status, 1);
  assert.match(removedFlag.stderr, /unknown argument: --start/);
  assert.equal(fs.existsSync(path.join(homeRoot2, "prefix")), false);
  const conflict = run("bash", [...args, "--enable-now", "--no-service"], { env });
  assert.equal(conflict.status, 1);
  assert.match(conflict.stderr, /--enable-now was requested but --no-service/);
  assert.equal(fs.existsSync(path.join(homeRoot2, "prefix", "lib", "nexcab")), false);
  const startResult = run(
    "bash",
    [...args, "--enable-now"],
    { env },
  );
  if (startResult.status === 0) {
    throw new Error("--enable-now succeeded although systemctl failed");
  }
  if ((startResult.stdout + startResult.stderr).includes("sudo")) {
    throw new Error("--enable-now fell back to privilege escalation");
  }
});

test("linux installer never deletes a pre-existing .old and rolls back a failed cutover", () => {
  const work = makeTempDir("install-old");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const installDir = path.join(prefix, "lib", "nexcab");
  const oldDir = path.join(prefix, "lib", "nexcab.old");

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (installed.status !== 0) {
    throw new Error(`install failed: ${installed.stderr}`);
  }

  // 1. A pre-existing .old directory carrying a sentinel is refused and the
  // sentinel and its contents survive untouched.
  fs.mkdirSync(oldDir, { recursive: true });
  fs.writeFileSync(path.join(oldDir, "SENTINEL"), "keep-me-old");
  const refusedDir = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (refusedDir.status === 0) {
    throw new Error("install accepted a pre-existing .old directory");
  }
  if (!refusedDir.stderr.includes("already exists")) {
    throw new Error(`the .old refusal lacks guidance: ${refusedDir.stderr}`);
  }
  if (fs.readFileSync(path.join(oldDir, "SENTINEL"), "utf8") !== "keep-me-old") {
    throw new Error("the pre-existing .old sentinel was modified or removed");
  }
  const versionAfterRefusal = run(path.join(installDir, "bin", "nexcab"), ["--version"]);
  if (versionAfterRefusal.status !== 0) {
    throw new Error("the original installation broke after a refused reinstall");
  }

  // 2. A pre-existing .old file is likewise refused and preserved verbatim.
  fs.rmSync(oldDir, { recursive: true, force: true });
  fs.writeFileSync(oldDir, "file-old-content");
  const refusedFile = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot },
  });
  if (refusedFile.status === 0) {
    throw new Error("install accepted a pre-existing .old file");
  }
  if (fs.readFileSync(oldDir, "utf8") !== "file-old-content") {
    throw new Error("the pre-existing .old file was modified or removed");
  }
  fs.rmSync(oldDir, { force: true });

  // 3. A failed cutover move (stubbed mv) restores the previous installation
  // untouched; only this run's backup and staging copies are removed.
  fs.writeFileSync(path.join(installDir, "ROLLBACK-SENTINEL"), "old-version");
  const realMv = run("sh", ["-c", "command -v mv"]).stdout.trim();
  if (!realMv) {
    throw new Error("cannot locate a real mv for the stub");
  }
  const stubDir = path.join(work, "mv-stub");
  fs.mkdirSync(stubDir, { recursive: true });
  fs.writeFileSync(
    path.join(stubDir, "mv"),
    `#!/bin/sh
src=""
dest=""
for a in "$@"; do
  [ "$a" = "--" ] && continue
  if [ -z "$src" ]; then src="$a"; fi
  dest="$a"
done
if [ -n "$NEXCAB_TEST_FAIL_CUTOVER" ] && [ "$dest" = "$NEXCAB_TEST_FAIL_CUTOVER" ]; then
  case "$src" in
    *.nexcab-stage.*) exit 1 ;;
  esac
fi
exec ${JSON.stringify(realMv)} "$@"
`,
    { mode: 0o755 },
  );
  const rollback = run(
    "bash",
    [path.join(extract, "install.sh"), "--prefix", prefix, "--home", home, "--no-service"],
    {
      env: {
        ...process.env,
        HOME: homeRoot,
        PATH: `${stubDir}:${process.env.PATH}`,
        NEXCAB_TEST_FAIL_CUTOVER: installDir,
      },
    },
  );
  if (rollback.status === 0) {
    throw new Error("install succeeded although the cutover move was stubbed to fail");
  }
  if (!rollback.stderr.includes("cannot move the staged installation into place")) {
    throw new Error(`unexpected cutover failure message: ${rollback.stderr}`);
  }
  if (!fs.existsSync(path.join(installDir, "ROLLBACK-SENTINEL"))) {
    throw new Error("the previous installation was not restored after a failed cutover");
  }
  if (fs.readFileSync(path.join(installDir, "ROLLBACK-SENTINEL"), "utf8") !== "old-version") {
    throw new Error("the restored installation is not the previous one");
  }
  if (fs.existsSync(oldDir)) {
    throw new Error("the backup directory survived a rolled-back cutover");
  }
  const leftovers = fs
    .readdirSync(path.join(prefix, "lib"))
    .filter((name) => name.startsWith(".nexcab-stage."));
  if (leftovers.length !== 0) {
    throw new Error(`staging leftovers after rollback: ${leftovers.join(", ")}`);
  }
  const versionAfterRollback = run(path.join(installDir, "bin", "nexcab"), ["--version"]);
  if (versionAfterRollback.status !== 0) {
    throw new Error("the original installation broke after a rolled-back cutover");
  }
});

test("external archive digest gates the linux installer", () => {
  const work = makeTempDir("install-digest");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const trueDigest = sha256(fs.readFileSync(archive));

  // A correct external digest lets the install proceed.
  const home1 = path.join(work, "user1");
  fs.mkdirSync(home1, { recursive: true });
  const verified = install({
    extractDir: extract,
    args: [
      "--prefix", path.join(home1, "prefix"),
      "--home", path.join(home1, "home"),
      "--no-service",
      "--archive", archive,
      "--expected-sha256", trueDigest,
    ],
    env: { HOME: home1 },
  });
  if (verified.status !== 0) {
    throw new Error(`install with a correct external digest failed: ${verified.stderr}`);
  }
  if (!fs.existsSync(path.join(home1, "prefix", "lib", "nexcab", "bin", "nexcab"))) {
    throw new Error("programs are missing after a digest-verified install");
  }

  // A wrong digest is refused before anything is written.
  const home2 = path.join(work, "user2");
  fs.mkdirSync(home2, { recursive: true });
  const refused = install({
    extractDir: extract,
    args: [
      "--prefix", path.join(home2, "prefix"),
      "--home", path.join(home2, "home"),
      "--no-service",
      "--archive", archive,
      "--expected-sha256", "0".repeat(64),
    ],
    env: { HOME: home2 },
  });
  if (refused.status === 0) {
    throw new Error("install accepted a wrong external digest");
  }
  if (!refused.stderr.includes("SHA-256 mismatch")) {
    throw new Error(`the digest refusal lacks guidance: ${refused.stderr}`);
  }
  if (fs.existsSync(path.join(home2, "prefix", "lib", "nexcab"))) {
    throw new Error("a wrong-digest install wrote program files");
  }

  // The pair is mandatory: --archive alone is refused and writes nothing.
  const home3 = path.join(work, "user3");
  fs.mkdirSync(home3, { recursive: true });
  const alone = install({
    extractDir: extract,
    args: [
      "--prefix", path.join(home3, "prefix"),
      "--home", path.join(home3, "home"),
      "--no-service",
      "--archive", archive,
    ],
    env: { HOME: home3 },
  });
  if (alone.status === 0) {
    throw new Error("install accepted --archive without --expected-sha256");
  }
  if (fs.existsSync(path.join(home3, "prefix", "lib", "nexcab"))) {
    throw new Error("an unpaired digest install wrote program files");
  }
});

test("external archive mode uses the controlled extraction tree independent of the executing directory", async () => {
  const work = makeTempDir("install-archive-controlled-tree");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const genuine = extractArchive(archive, path.join(work, "extract-genuine"));
  const evil = extractArchive(archive, path.join(work, "extract-evil"));
  const trueDigest = sha256(fs.readFileSync(archive));
  const genuineManifestSha = sha256(fs.readFileSync(path.join(genuine, "manifest.json")));

  // Build an internally self-consistent alternate directory. Archive mode no
  // longer compares or loads the executing directory's contents; it must
  // install only from the controlled archive extraction.
  const evilReadme = path.join(evil, "README.md");
  fs.appendFileSync(evilReadme, "\nlocal-only package variant\n");
  const manifestPath = path.join(evil, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const readmeEntry = manifest.files.find((entry) => entry.path === "README.md");
  if (!readmeEntry) throw new Error("manifest lacks a README.md entry");
  const evilReadmeData = fs.readFileSync(evilReadme);
  readmeEntry.size = evilReadmeData.length;
  readmeEntry.sha256 = sha256(evilReadmeData);
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  const sumsPath = path.join(evil, "SHA256SUMS");
  const sumsLines = fs
    .readFileSync(sumsPath, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const [digest, rel] = line.split(/\s{2}/);
      if (rel === "README.md") return `${sha256(evilReadmeData)}  README.md`;
      if (rel === "manifest.json") return `${sha256(fs.readFileSync(manifestPath))}  manifest.json`;
      return `${digest}  ${rel}`;
    });
  fs.writeFileSync(sumsPath, `${sumsLines.join("\n")}\n`);
  for (const line of sumsLines) {
    const [digest, rel] = line.split(/\s{2}/);
    if (sha256(fs.readFileSync(path.join(evil, rel))) !== digest) {
      throw new Error(`precondition: evil package local SHA256SUMS mismatch for ${rel}`);
    }
  }
  const evilManifestSha = sha256(fs.readFileSync(manifestPath));

  const tmpDir = path.join(work, "tmp-controlled");
  fs.mkdirSync(tmpDir, { recursive: true });
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const configHome = path.join(work, "config");
  const logPath = path.join(work, "systemctl.log");
  const stubDir = makeSystemctlStub(work, "stub", logPath);
  const env = {
    HOME: homeRoot,
    XDG_CONFIG_HOME: configHome,
    TMPDIR: tmpDir,
    PATH: `${stubDir}:${process.env.PATH}`,
  };

  // Running the alternate directory entry with the genuine archive installs
  // the genuine controlled content, not the executing directory's content.
  const installed = install({
    extractDir: evil,
    args: [
      "--prefix", prefix,
      "--home", home,
      "--no-service",
      "--archive", archive,
      "--expected-sha256", trueDigest,
    ],
    env,
  });
  if (installed.status !== 0) {
    throw new Error(`archive-mode install from an alternate executing directory failed: ${installed.stderr}`);
  }
  const installedManifest = path.join(prefix, "lib", "nexcab", "manifest.json");
  if (!fs.existsSync(installedManifest)) throw new Error("controlled-tree install did not install the manifest");
  const installedManifestSha = sha256(fs.readFileSync(installedManifest));
  if (installedManifestSha !== genuineManifestSha || installedManifestSha === evilManifestSha) {
    throw new Error("installed manifest did not come from the controlled archive extraction");
  }
  if (fs.readdirSync(tmpDir).length !== 0) {
    throw new Error(`controlled extraction temp directory was not cleaned: ${fs.readdirSync(tmpDir).join(", ")}`);
  }

  // Unsafe archive contents are rejected by the installer's own extraction
  // checks even when the external digest matches the unsafe archive.
  const escapeArchive = path.join(work, "escape.tar.gz");
  await rearchiveFixture(genuine, escapeArchive, [{ name: "../escape/", mode: 0o755, type: "directory" }]);
  const escapeDigest = sha256(fs.readFileSync(escapeArchive));
  const escapeHomeRoot = path.join(work, "user-escape");
  fs.mkdirSync(escapeHomeRoot, { recursive: true });
  const escaped = install({
    extractDir: genuine,
    args: [
      "--prefix", path.join(escapeHomeRoot, "prefix"),
      "--home", path.join(escapeHomeRoot, "home"),
      "--no-service",
      "--archive", escapeArchive,
      "--expected-sha256", escapeDigest,
    ],
    env: { ...env, HOME: escapeHomeRoot },
  });
  if (escaped.status === 0) {
    throw new Error("install accepted an archive with a path-escape member");
  }
  if (!/unsafe archive member path/i.test(escaped.stderr)) {
    throw new Error(`path-escape refusal lacks guidance: ${escaped.stderr}`);
  }
  if (fs.existsSync(path.join(escapeHomeRoot, "prefix")) || fs.existsSync(path.join(work, "escape"))) {
    throw new Error("path-escape archive install wrote outside its temporary directory");
  }
  if (fs.readdirSync(tmpDir).length !== 0) {
    throw new Error(`path-escape refusal left a temp directory: ${fs.readdirSync(tmpDir).join(", ")}`);
  }
});

test("verified archive install uses the controlled copy after the original archive path is replaced", () => {
  const work = makeTempDir("install-controlled-copy");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const genuine = extractArchive(archive, path.join(work, "extract-genuine"));
  const originalBytes = fs.readFileSync(archive);
  const digest = sha256(originalBytes);
  const genuineBinaryDigest = sha256(fs.readFileSync(path.join(genuine, "bin", "nexcab")));
  const realSha = run("sh", ["-c", "command -v sha256sum"]).stdout.trim();
  if (!realSha) throw new Error("precondition: system sha256sum must be available");
  const stubDir = path.join(work, "sha-stub");
  fs.mkdirSync(stubDir, { recursive: true });
  const marker = path.join(work, "archive-mutated.marker");
  fs.writeFileSync(
    path.join(stubDir, "sha256sum"),
    `#!/bin/sh\nif [ ! -f "$MUTATE_MARKER" ]; then\n  : > "$MUTATE_MARKER"\n  printf '%s' 'tampered-after-copy' > "$MUTATE_ARCHIVE"\nfi\nexec "$REAL_SHA256SUM" "$@"\n`,
    { mode: 0o755 },
  );
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const tmpDir = path.join(work, "tmp");
  fs.mkdirSync(tmpDir, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const result = install({
    extractDir: genuine,
    args: ["--prefix", prefix, "--home", home, "--no-service", "--archive", archive, "--expected-sha256", digest],
    env: {
      HOME: homeRoot,
      TMPDIR: tmpDir,
      PATH: `${stubDir}:${process.env.PATH}`,
      MUTATE_MARKER: marker,
      MUTATE_ARCHIVE: archive,
      REAL_SHA256SUM: realSha,
    },
  });
  if (result.status !== 0) throw new Error(`install after archive substitution failed: ${result.stderr}`);
  if (!fs.existsSync(marker)) throw new Error("precondition: archive substitution hook did not run");
  if (fs.readFileSync(archive, "utf8") !== "tampered-after-copy") {
    throw new Error("precondition: original archive path was replaced after the controlled copy");
  }
  const installed = path.join(prefix, "lib", "nexcab", "bin", "nexcab");
  if (sha256(fs.readFileSync(installed)) !== genuineBinaryDigest) {
    throw new Error("installed binary did not come from the controlled archive copy");
  }
  if (fs.readdirSync(tmpDir).length !== 0) {
    throw new Error(`install left controlled temp directories: ${fs.readdirSync(tmpDir).join(", ")}`);
  }
});

test("foreign units are preserved and never enabled or started", () => {
  const work = makeTempDir("install-foreign-unit");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const configHome = path.join(work, "config");
  fs.mkdirSync(path.join(configHome, "systemd", "user"), { recursive: true });
  const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
  const foreignContent =
    "[Unit]\nDescription=foreign unit\n\n[Service]\nExecStart=/usr/bin/false\n";
  fs.writeFileSync(unitPath, foreignContent);

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const logPath = path.join(work, "systemctl.log");
  const stubDir = makeSystemctlStub(work, "stub", logPath);
  const runtimeDir = path.join(work, "runtime");
  prepareRuntime(runtimeDir);
  const stubEnv = {
    HOME: homeRoot,
    XDG_CONFIG_HOME: configHome,
    XDG_RUNTIME_DIR: runtimeDir,
    PATH: `${stubDir}:${process.env.PATH}`,
  };

  // --enable-now over a pre-existing foreign unit fails before any write and
  // records no enable/start call.
  const refused = run(
    "bash",
    [path.join(extract, "install.sh"), "--prefix", prefix, "--home", home, "--enable-now"],
    { env: stubEnv },
  );
  if (refused.status === 0) {
    throw new Error("install accepted --enable-now over a foreign unit");
  }
  if (!refused.stderr.includes("not managed by the nexcab installer")) {
    throw new Error(`the foreign-unit refusal lacks guidance: ${refused.stderr}`);
  }
  const refusedCalls = readStubLog(logPath);
  if (refusedCalls.includes("--user start") || refusedCalls.includes("--user enable")) {
    throw new Error(`the stub recorded control calls over a foreign unit:\n${refusedCalls}`);
  }
  if (fs.readFileSync(unitPath, "utf8") !== foreignContent) {
    throw new Error("the foreign unit was modified by a refused --enable-now install");
  }
  if (fs.existsSync(path.join(prefix, "lib", "nexcab"))) {
    throw new Error("a refused foreign-unit install wrote program files");
  }

  // Without --enable-now the foreign unit is preserved with a warning and the
  // programs install normally.
  const preserved = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home],
    env: stubEnv,
  });
  if (preserved.status !== 0) {
    throw new Error(`install over a foreign unit without --enable-now failed: ${preserved.stderr}`);
  }
  if (!(preserved.stdout + preserved.stderr).includes("not managed by the nexcab installer")) {
    throw new Error("the foreign-unit warning is missing");
  }
  if (fs.readFileSync(unitPath, "utf8") !== foreignContent) {
    throw new Error("the foreign unit was overwritten by a preserved install");
  }
  if (!fs.existsSync(path.join(prefix, "lib", "nexcab", "bin", "nexcab"))) {
    throw new Error("programs were not installed alongside a preserved foreign unit");
  }

  // A fresh installer-managed unit with --enable-now drives systemctl correctly.
  const work2 = makeTempDir("install-start-args");
  const homeRoot2 = path.join(work2, "user");
  fs.mkdirSync(homeRoot2, { recursive: true });
  const configHome2 = path.join(work2, "config");
  fs.mkdirSync(configHome2, { recursive: true });
  const logPath2 = path.join(work2, "systemctl.log");
  const stubDir2 = makeSystemctlStub(work2, "stub", logPath2);
  const runtimeDir2 = path.join(work2, "runtime");
  prepareRuntime(runtimeDir2);
  const started = run(
    "bash",
    [
      path.join(extract, "install.sh"),
      "--prefix", path.join(homeRoot2, "prefix"),
      "--home", path.join(homeRoot2, "home"),
      "--enable-now",
    ],
    {
      env: {
        HOME: homeRoot2,
        XDG_CONFIG_HOME: configHome2,
        XDG_RUNTIME_DIR: runtimeDir2,
        PATH: `${stubDir2}:${process.env.PATH}`,
      },
    },
  );
  if (started.status !== 0) {
    throw new Error(`--enable-now over a managed unit failed: ${started.stderr}`);
  }
  const calls = readStubLog(logPath2);
  for (const expected of ["--user daemon-reload", "--user enable --now nexcab.service"]) {
    if (!calls.includes(expected)) {
      throw new Error(`the stub did not record: ${expected}\n${calls}`);
    }
  }
});

test("nexcab-service.sh refuses to control foreign or unowned units", () => {
  const work = makeTempDir("service-foreign");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  const configHome = path.join(work, "config");
  fs.mkdirSync(path.join(configHome, "systemd", "user"), { recursive: true });
  const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
  const installDir = path.join(prefix, "lib", "nexcab");

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome },
  });
  if (installed.status !== 0) {
    throw new Error(`install failed: ${installed.stderr}`);
  }
  const logPath = path.join(work, "systemctl.log");
  const stubDir = makeSystemctlStub(work, "stub", logPath);
  const runtimeDir = path.join(work, "runtime");
  prepareRuntime(runtimeDir);
  const stubEnv = {
    HOME: homeRoot,
    XDG_CONFIG_HOME: configHome,
    XDG_RUNTIME_DIR: runtimeDir,
    PATH: `${stubDir}:${process.env.PATH}`,
  };
  const serviceScript = path.join(installDir, "service", "nexcab-service.sh");

  // A foreign unit (no installer marker): every control action is refused
  // and no systemctl call is recorded.
  fs.writeFileSync(unitPath, "[Unit]\nDescription=foreign\n");
  for (const action of ["start", "stop", "enable", "disable"]) {
    const result = run("bash", [serviceScript, action], { env: stubEnv });
    if (result.status === 0) {
      throw new Error(`service ${action} controlled a foreign unit`);
    }
    if (!result.stderr.includes("not managed by the nexcab installer")) {
      throw new Error(`service ${action} refusal lacks guidance: ${result.stderr}`);
    }
  }
  if (readStubLog(logPath).trim() !== "") {
    throw new Error(`the stub recorded calls while a foreign unit was in place:\n${readStubLog(logPath)}`);
  }

  // A marked unit that does not belong to this installation is also refused.
  fs.writeFileSync(
    unitPath,
    '# Managed by the nexcab installer; regenerate by re-running install.sh.\n[Service]\nExecStart="/tmp/elsewhere/bin/nexcabd" --home "/tmp/elsewhere"\n',
  );
  const foreignBytes = fs.readFileSync(unitPath);
  const expectForeignRefusal = () => {
    const result = run("bash", [serviceScript, "start"], { env: stubEnv });
    if (result.status === 0 || !result.stderr.includes("does not belong to this installation")) {
      throw new Error(`expected an ownership refusal: ${result.stderr}`);
    }
    if (readStubLog(logPath).trim() !== "") {
      throw new Error(`the stub recorded calls for an unowned unit:\n${readStubLog(logPath)}`);
    }
  };
  const reinstall = () => {
    const result = install({ extractDir: extract, args: ["--prefix", prefix, "--home", home], env: stubEnv });
    if (result.status !== 0) throw new Error(`reinstall failed: ${result.stderr}`);
  };
  expectForeignRefusal();
  reinstall();
  if (!fs.readFileSync(unitPath).equals(foreignBytes)) {
    throw new Error("reinstall changed another installation's unit");
  }
  expectForeignRefusal();

  // Only explicit removal of the foreign fixture permits a new managed unit.
  fs.unlinkSync(unitPath);
  reinstall();
  const managed = run("bash", [serviceScript, "start"], { env: stubEnv });
  if (managed.status !== 0) {
    throw new Error(`service start failed over the managed unit: ${managed.stderr}`);
  }
  if (!readStubLog(logPath).includes("--user start nexcab.service")) {
    throw new Error(`the stub did not record the managed start:\n${readStubLog(logPath)}`);
  }
});

test("verify rejects escaping and stray directory entries before extraction", async () => {
  const work = makeTempDir("verify-dir-entries");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));

  const tmpDir = os.tmpdir();
  // The verifier's own footprint in the system temp dir: its workdirs and
  // the escape target of a malicious entry. Nothing else may appear.
  const verifyWorkdirs = () =>
    fs
      .readdirSync(tmpDir)
      .filter((name) => name.startsWith("nexcab-verify-"))
      .sort();
  const assertNoVerifyFootprint = (label, before) => {
    if (fs.existsSync(path.join(tmpDir, "escape"))) {
      throw new Error(`${label}: an escape directory was created outside the temp dir`);
    }
    const after = verifyWorkdirs();
    if (after.join("\n") !== before.join("\n")) {
      throw new Error(
        `${label}: verify leaked temp workdirs:\n` +
          `before: ${before.join(", ")}\nafter: ${after.join(", ")}`,
      );
    }
  };

  // 1. tar with otherwise-valid manifest content plus a "../escape/"
  //    directory entry: rejected before extraction, nothing created.
  const escapeTar = path.join(work, "escape-dir.tar.gz");
  await rearchiveFixture(extract, escapeTar, [{ name: "../escape/", mode: 0o755, type: "directory" }]);
  let before = verifyWorkdirs();
  let result = verifyArchive(escapeTar);
  if (result.status === 0) throw new Error("escaping directory tar entry was accepted");
  if (!result.stderr.includes("unsafe path")) {
    throw new Error(`the escaping tar refusal lacks guidance: ${result.stderr}`);
  }
  assertNoVerifyFootprint("tar escape", before);

  // 2. zip with the same escaping directory entry.
  const escapeZip = path.join(work, "escape-dir.zip");
  await rearchiveFixture(extract, escapeZip, [{ name: "../escape/", mode: 0o755, type: "directory" }]);
  before = verifyWorkdirs();
  result = verifyArchive(escapeZip);
  if (result.status === 0) throw new Error("escaping directory zip entry was accepted");
  if (!result.stderr.includes("unsafe path")) {
    throw new Error(`the escaping zip refusal lacks guidance: ${result.stderr}`);
  }
  assertNoVerifyFootprint("zip escape", before);

  const collisionZip = path.join(work, "case-collision.zip");
  await rearchiveFixture(extract, collisionZip, [
    { name: "doc/A.txt", mode: 0o644, data: Buffer.from("first") },
    { name: "doc/a.txt", mode: 0o644, data: Buffer.from("second") },
  ]);
  result = verifyArchive(collisionZip);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /ZIP member collides/);
  assertNoVerifyFootprint("zip collision", before);

  // 2b. Windows drive-letter absolute directory entry is rejected too.
  const driveZip = path.join(work, "drive-dir.zip");
  await rearchiveFixture(extract, driveZip, [{ name: "C:/escape-drive/", mode: 0o755, type: "directory" }]);
  result = verifyArchive(driveZip);
  if (result.status === 0 || !result.stderr.includes("unsafe path")) {
    throw new Error("zip drive-letter escape was not rejected with unsafe path");
  }
  assertNoVerifyFootprint("zip drive escape", before);

  // 3. A safe-but-unexpected (stray) directory entry is rejected as well.
  const strayTar = path.join(work, "stray-dir.tar.gz");
  await rearchiveFixture(extract, strayTar, [{ name: "stray/", mode: 0o755, type: "directory" }]);
  before = verifyWorkdirs();
  result = verifyArchive(strayTar);
  if (result.status === 0) throw new Error("stray directory tar entry was accepted");
  if (!result.stderr.includes("unexpected directory entry")) {
    throw new Error(`the stray directory refusal lacks guidance: ${result.stderr}`);
  }
  assertNoVerifyFootprint("stray directory", before);

  // 4. The untampered package still verifies: the checks above are targeted,
  //    not blanket failures.
  before = verifyWorkdirs();
  result = verifyArchive(archive, ["--platform", "linux", "--arch", "x86_64"]);
  if (result.status !== 0) {
    throw new Error(`the untampered package no longer verifies: ${result.stderr}`);
  }
  assertNoVerifyFootprint("untampered verify", before);
});

test("uninstaller ownership boundaries refuse foreign, unowned and registered units", async () => {
  const work = makeTempDir("uninstall-boundaries");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const prefix = path.join(homeRoot, "prefix");
  const home = path.join(homeRoot, "home");
  await prepareHome(home);
  const configHome = path.join(work, "config");
  const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
  fs.mkdirSync(path.dirname(unitPath), { recursive: true });

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const installDir = path.join(prefix, "lib", "nexcab");
  const uninstallScript = path.join(extract, "uninstall.sh");

  // Program-only install: the installer writes no unit file.
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome },
  });
  if (installed.status !== 0) throw new Error(`install failed: ${installed.stderr}`);

  const logPath = path.join(work, "systemctl.log");
  const stubDir = makeSystemctlStub(work, "stub", logPath);
  const stubEnv = {
    HOME: homeRoot,
    XDG_CONFIG_HOME: configHome,
    PATH: `${stubDir}:${process.env.PATH}`,
  };
  const uninstall = (extraArgs) =>
    run("bash", [uninstallScript, "--prefix", prefix, "--home", home, ...extraArgs], {
      env: stubEnv,
    });

  // 1. A foreign unit (no installer marker) blocks the uninstall; nothing is
  //    deleted and no systemctl disable/stop call is made.
  const foreignContent =
    "[Unit]\nDescription=foreign unit\n\n[Service]\nExecStart=/usr/bin/false\n";
  fs.writeFileSync(unitPath, foreignContent);
  let result = uninstall([]);
  if (result.status === 0) throw new Error("uninstall accepted a foreign unit");
  if (!fs.existsSync(installDir)) {
    throw new Error("the program directory was removed despite a foreign unit");
  }
  if (fs.readFileSync(unitPath, "utf8") !== foreignContent) {
    throw new Error("the foreign unit was modified");
  }
  let calls = readStubLog(logPath);
  if (calls.includes("disable") || calls.includes("stop")) {
    throw new Error(`the stub recorded disable/stop calls over a foreign unit:\n${calls}`);
  }

  // 2. A marked unit whose ExecStart points elsewhere is also refused.
  fs.writeFileSync(
    unitPath,
    '# Managed by the nexcab installer; regenerate by re-running install.sh.\n[Service]\nExecStart="/tmp/elsewhere/bin/nexcabd" --home "/tmp/elsewhere"\n',
  );
  result = uninstall([]);
  if (result.status === 0) {
    throw new Error("uninstall accepted a unit from another installation");
  }
  if (!fs.existsSync(installDir)) {
    throw new Error("the program directory was removed despite a foreign ExecStart");
  }
  if (!fs.existsSync(unitPath)) throw new Error("the unowned unit was removed");
  calls = readStubLog(logPath);
  if (calls.includes("disable") || calls.includes("stop")) {
    throw new Error(`the stub recorded disable/stop calls for an unowned unit:\n${calls}`);
  }

  // 3. A managed unit with a failing disable/stop stub: non-zero exit, the
  //    program directory and the unit are preserved, the call was attempted.
  fs.rmSync(unitPath);
  const withUnit = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home],
    env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome },
  });
  if (withUnit.status !== 0) throw new Error(`install with unit failed: ${withUnit.stderr}`);
  if (!fs.existsSync(unitPath)) throw new Error("the installer did not write the unit");
  const failStubDir = path.join(work, "stub-fail");
  fs.mkdirSync(failStubDir, { recursive: true });
  fs.writeFileSync(
    path.join(failStubDir, "systemctl"),
    `#!/bin/sh\nprintf '%s\\n' "$*" >> "${logPath}"\ncase "$*" in *disable*|*stop*) exit 1 ;; esac\nexit 0\n`,
    { mode: 0o755 },
  );
  fs.rmSync(logPath, { force: true });
  result = run("bash", [uninstallScript, "--prefix", prefix, "--home", home], {
    env: { ...stubEnv, PATH: `${failStubDir}:${process.env.PATH}` },
  });
  if (result.status === 0) {
    throw new Error("uninstall succeeded although disable --now failed");
  }
  if (!fs.existsSync(installDir)) {
    throw new Error("the program directory was removed despite a failed stop");
  }
  if (!fs.existsSync(unitPath)) {
    throw new Error("the unit was removed despite a failed stop");
  }
  if (!readStubLog(logPath).includes("--user disable --now nexcab.service")) {
    throw new Error(
      `the failing stub did not record the deregistration attempt:\n${readStubLog(logPath)}`,
    );
  }

  // 4. --no-service refuses to remove an installation that owns a unit; no
  //    disable/stop call is made and everything is preserved.
  fs.rmSync(logPath, { force: true });
  result = uninstall(["--no-service"]);
  if (result.status === 0) {
    throw new Error("--no-service removed a registered service unit");
  }
  if (!fs.existsSync(installDir)) {
    throw new Error("--no-service removed the program directory of a registered service");
  }
  if (!fs.existsSync(unitPath)) throw new Error("--no-service removed the unit");
  calls = readStubLog(logPath);
  if (calls.includes("disable") || calls.includes("stop")) {
    throw new Error(`--no-service made disable/stop calls over a managed unit:\n${calls}`);
  }

  // 5. The normal path over the managed unit succeeds: the service is
  //    deregistered, the unit and program directory are removed, home is kept.
  fs.rmSync(logPath, { force: true });
  result = uninstall([]);
  if (result.status !== 0) {
    throw new Error(`normal uninstall over a managed unit failed: ${result.stderr}`);
  }
  if (fs.existsSync(installDir)) {
    throw new Error("the program directory survived a successful uninstall");
  }
  if (fs.existsSync(unitPath)) {
    throw new Error("the unit survived a successful uninstall");
  }
  if (!readStubLog(logPath).includes("--user disable --now nexcab.service")) {
    throw new Error(`the stub did not record the deregistration:\n${readStubLog(logPath)}`);
  }
  if (!fs.existsSync(path.join(home, "config.toml"))) {
    throw new Error("uninstall removed the home");
  }

  // 6. Repeated uninstall is idempotent.
  result = uninstall([]);
  if (result.status !== 0) {
    throw new Error(`repeated uninstall was not idempotent: ${result.stderr}`);
  }
});

test("symlinked service units are refused by installer and uninstaller", async () => {
  const work = makeTempDir("unit-symlink");
  const homeRoot = path.join(work, "user");
  fs.mkdirSync(homeRoot, { recursive: true });
  const home = path.join(homeRoot, "home");
  await prepareHome(home);
  const prefix = path.join(homeRoot, "prefix");
  const configHome = path.join(work, "config");
  const unitPath = path.join(configHome, "systemd", "user", "nexcab.service");
  fs.mkdirSync(path.dirname(unitPath), { recursive: true });

  // The link target carries the installer marker; the link itself must
  // still be refused explicitly (never written through or followed).
  const target = path.join(work, "elsewhere-unit");
  fs.writeFileSync(
    target,
    '# Managed by the nexcab installer; regenerate by re-running install.sh.\n[Service]\nExecStart="/usr/bin/false"\n',
  );
  fs.symlinkSync(target, unitPath);

  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));

  // The installer refuses before any write: the link and its target survive.
  const refused = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home],
    env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome },
  });
  if (refused.status === 0) throw new Error("installer wrote through a symlinked unit");
  if (!refused.stderr.includes("symlink")) {
    throw new Error(`the installer symlink refusal lacks guidance: ${refused.stderr}`);
  }
  if (!fs.lstatSync(unitPath).isSymbolicLink()) {
    throw new Error("the installer removed or replaced the symlinked unit");
  }
  if (!fs.readFileSync(target, "utf8").includes("nexcab installer")) {
    throw new Error("the link target was modified");
  }
  if (fs.existsSync(path.join(prefix, "lib", "nexcab"))) {
    throw new Error("the installer wrote program files despite a symlinked unit");
  }

  // A program-only install (--no-service never touches the unit path)
  // succeeds alongside the untouched symlink.
  const installed = install({
    extractDir: extract,
    args: ["--prefix", prefix, "--home", home, "--no-service"],
    env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome },
  });
  if (installed.status !== 0) {
    throw new Error(`program-only install failed: ${installed.stderr}`);
  }

  // The uninstaller refuses to follow or remove a symlinked unit and keeps
  // the program directory.
  const refusedUninstall = run(
    "bash",
    [path.join(extract, "uninstall.sh"), "--prefix", prefix, "--home", home],
    { env: { HOME: homeRoot, XDG_CONFIG_HOME: configHome } },
  );
  if (refusedUninstall.status === 0) {
    throw new Error("uninstaller followed a symlinked unit");
  }
  if (!refusedUninstall.stderr.includes("symlink")) {
    throw new Error(`the uninstaller symlink refusal lacks guidance: ${refusedUninstall.stderr}`);
  }
  if (!fs.lstatSync(unitPath).isSymbolicLink()) {
    throw new Error("the uninstaller removed the symlinked unit");
  }
  if (!fs.existsSync(path.join(prefix, "lib", "nexcab"))) {
    throw new Error(
      "the uninstaller removed the program directory despite a symlinked unit",
    );
  }
});

test("installer and uninstaller verify common.sh before sourcing it and reject tampered helpers", () => {
  const work = makeTempDir("common-helper-gate");
  const archive = copyLinuxPackage(path.join(work, "dist"));
  const extract = extractArchive(archive, path.join(work, "extract"));
  const commonPath = path.join(extract, "common.sh");
  const sumsPath = path.join(extract, "SHA256SUMS");
  const originalCommon = fs.readFileSync(commonPath);
  const originalSums = fs.readFileSync(sumsPath);
  const sentinel = path.join(work, "common-ran-sentinel");
  const maliciousCommon = `#!/usr/bin/env bash\ntouch ${JSON.stringify(sentinel)}\n`;

  const restorePackage = () => {
    fs.rmSync(commonPath, { force: true });
    fs.writeFileSync(commonPath, originalCommon, { mode: 0o755 });
    fs.writeFileSync(sumsPath, originalSums, { mode: 0o644 });
  };

  // A normal program-only install supplies the program directory used by the
  // uninstaller refusal checks below.
  const installedHomeRoot = path.join(work, "installed-user");
  fs.mkdirSync(installedHomeRoot, { recursive: true });
  const installedPrefix = path.join(installedHomeRoot, "prefix");
  const installedHome = path.join(installedHomeRoot, "home");
  const installed = install({
    extractDir: extract,
    args: ["--prefix", installedPrefix, "--home", installedHome, "--no-service"],
    env: { HOME: installedHomeRoot },
  });
  if (installed.status !== 0) {
    throw new Error(`normal install before helper tampering failed: ${installed.stderr}`);
  }
  const installedDir = path.join(installedPrefix, "lib", "nexcab");

  const variants = [
    {
      label: "missing",
      mutate: () => fs.rmSync(commonPath, { force: true }),
      expect: /missing or unsafe: common\.sh|missing.*common\.sh/i,
    },
    {
      label: "symlink",
      mutate: () => {
        const target = path.join(work, "malicious-common.sh");
        fs.writeFileSync(target, maliciousCommon, { mode: 0o755 });
        fs.rmSync(commonPath, { force: true });
        fs.symlinkSync(target, commonPath);
      },
      expect: /missing or unsafe: common\.sh|symlink/i,
    },
    {
      label: "replaced",
      mutate: () => {
        fs.rmSync(commonPath, { force: true });
        fs.writeFileSync(commonPath, maliciousCommon, { mode: 0o755 });
      },
      expect: /digest mismatch for common\.sh/i,
    },
    {
      label: "unlisted",
      mutate: () => {
        const lines = originalSums
          .toString("utf8")
          .split("\n")
          .filter((line) => !line.endsWith("  common.sh"));
        fs.writeFileSync(sumsPath, lines.join("\n"), { mode: 0o644 });
      },
      expect: /does not list common\.sh/i,
    },
  ];

  for (const variant of variants) {
    restorePackage();
    variant.mutate();
    const homeRoot = path.join(work, `user-${variant.label}`);
    fs.mkdirSync(homeRoot, { recursive: true });
    const prefix = path.join(homeRoot, "prefix");
    const home = path.join(homeRoot, "home");
    const configHome = path.join(work, `config-${variant.label}`);
    const logPath = path.join(work, `systemctl-${variant.label}.log`);
    const stubDir = makeSystemctlStub(work, `stub-${variant.label}`, logPath);
    const env = {
      HOME: homeRoot,
      XDG_CONFIG_HOME: configHome,
      PATH: `${stubDir}:${process.env.PATH}`,
    };

    const refusedInstall = run(
      "bash",
      [path.join(extract, "install.sh"), "--prefix", prefix, "--home", home, "--enable-now"],
      { env },
    );
    if (refusedInstall.status === 0) {
      throw new Error(`${variant.label}: install accepted an unverified common.sh`);
    }
    if (!variant.expect.test(refusedInstall.stdout + refusedInstall.stderr)) {
      throw new Error(`${variant.label}: install refusal lacks guidance: ${refusedInstall.stderr}`);
    }
    if (fs.existsSync(sentinel)) {
      throw new Error(`${variant.label}: unverified common.sh code ran during install`);
    }
    if (fs.existsSync(prefix)) {
      throw new Error(`${variant.label}: refused install created the prefix directory`);
    }
    if (fs.existsSync(path.join(configHome, "systemd", "user", "nexcab.service"))) {
      throw new Error(`${variant.label}: refused install wrote a service unit`);
    }
    if (readStubLog(logPath).trim() !== "") {
      throw new Error(`${variant.label}: refused install called systemctl:\n${readStubLog(logPath)}`);
    }

    const refusedUninstall = run(
      "bash",
      [path.join(extract, "uninstall.sh"), "--prefix", installedPrefix, "--home", installedHome],
      {
        env: {
          HOME: installedHomeRoot,
          XDG_CONFIG_HOME: path.join(work, `uninstall-config-${variant.label}`),
          PATH: `${stubDir}:${process.env.PATH}`,
        },
      },
    );
    if (refusedUninstall.status === 0) {
      throw new Error(`${variant.label}: uninstall accepted an unverified common.sh`);
    }
    if (!variant.expect.test(refusedUninstall.stdout + refusedUninstall.stderr)) {
      throw new Error(`${variant.label}: uninstall refusal lacks guidance: ${refusedUninstall.stderr}`);
    }
    if (fs.existsSync(sentinel)) {
      throw new Error(`${variant.label}: unverified common.sh code ran during uninstall`);
    }
    if (!fs.existsSync(installedDir) || !fs.existsSync(path.join(installedDir, "bin", "nexcab"))) {
      throw new Error(`${variant.label}: refused uninstall removed the program directory`);
    }
    if (readStubLog(logPath).trim() !== "") {
      throw new Error(`${variant.label}: refused uninstall called systemctl:\n${readStubLog(logPath)}`);
    }
  }

  // Restoring the valid package lets the normal uninstall path complete.
  restorePackage();
  fs.rmSync(sentinel, { force: true });
  const normalUninstall = run(
    "bash",
    [path.join(extract, "uninstall.sh"), "--prefix", installedPrefix, "--home", installedHome],
    { env: { HOME: installedHomeRoot, XDG_CONFIG_HOME: path.join(work, "uninstall-config-ok") } },
  );
  if (normalUninstall.status !== 0) {
    throw new Error(`normal uninstall after helper gate checks failed: ${normalUninstall.stderr}`);
  }
  if (fs.existsSync(installedDir)) {
    throw new Error("normal uninstall did not remove the program directory");
  }
});

test("windows installer scripts verify common.ps1 before dot-sourcing (static; real host pending S5)", () => {
  const readSource = (name) =>
    fs.readFileSync(path.join(REPO_ROOT, "scripts", "build", "packaging", "windows", name), "utf8");
  for (const name of ["install.ps1", "uninstall.ps1"]) {
    const text = readSource(name);
    assert.match(text, /\[string\]\$HomeDir\b/);
    assert.doesNotMatch(text, /\[Alias\(['"]Home['"]\)\]/i);
    if (!text.includes("function Assert-PlainFile")) {
      throw new Error(`${name} lacks the pre-load plain-file check`);
    }
    if (!text.includes("ReparsePoint")) {
      throw new Error(`${name} does not reject symlink/reparse-point helpers`);
    }
    if (!text.includes("SHA256SUMS does not list common.ps1")) {
      throw new Error(`${name} does not require common.ps1 to be listed in SHA256SUMS`);
    }
    if (!text.includes("common.ps1 digest does not match SHA256SUMS")) {
      throw new Error(`${name} does not verify the common.ps1 digest before loading it`);
    }
    if (text.includes(". (Join-Path $srcDir 'common.ps1')")) {
      throw new Error(`${name} still dot-sources common.ps1 directly before verification`);
    }
    const dotIndex = text.indexOf(". $commonPath");
    const sumsLoopIndex = text.indexOf("foreach ($line in (Get-Content -LiteralPath $sumsPath))");
    const digestGateIndex = text.indexOf("common.ps1 digest does not match SHA256SUMS");
    if (!(sumsLoopIndex > 0 && digestGateIndex > sumsLoopIndex && dotIndex > digestGateIndex)) {
      throw new Error(`${name} dot-sources common.ps1 before the SHA256SUMS/digest gate`);
    }
  }

  const installPs1Text = readSource("install.ps1");
  for (const fragment of [
    "ArchiveTempDir",
    "System.IO.Compression.ZipFile",
    "DirectorySecurity",
    "ReparsePoint",
    "Remove-ArchiveTemp",
    "$packageDir = $extractRootFull",
    "Copy-Item -LiteralPath $ArchivePath -Destination $archiveCopy",
    "Get-FileHash -LiteralPath $archiveCopy",
    "OpenRead($archiveCopy)",
    "Expected exactly one bin/nexcabd.exe",
    "StringComparison]::Ordinal",
    "'CreateNew', 'Write', 'None'",
    "& $bootstrap --extract-package $archiveCopy $expectedLower $extractRootFull",
    "$commonPath = Join-Path $packageDir 'common.ps1'",
  ]) {
    if (!installPs1Text.includes(fragment)) {
      throw new Error(`install.ps1 is missing archive-binding fragment: ${fragment}`);
    }
  }
  for (const forbidden of [
    "Join-Path $srcDir 'common.ps1'",
    "Copy-Item -LiteralPath (Join-Path $srcDir",
    "Get-ChildItem -LiteralPath $srcDir",
    "OpenRead($ArchivePath)",
    "Expand-Archive -LiteralPath",
    "Get-FileHash -LiteralPath $ArchivePath",
  ]) {
    if (installPs1Text.includes(forbidden)) {
      throw new Error(`install.ps1 still reads the original archive or script directory: ${forbidden}`);
    }
  }
  const gate = [
    "Copy-Item -LiteralPath $ArchivePath -Destination $archiveCopy",
    "Get-FileHash -LiteralPath $archiveCopy",
    "external archive SHA-256 mismatch",
    "OpenRead($archiveCopy)",
    "Expected exactly one bin/nexcabd.exe",
    "'CreateNew', 'Write', 'None'",
    "& $bootstrap --extract-package $archiveCopy $expectedLower $extractRootFull",
    "$packageDir = $extractRootFull",
    ". $commonPath",
  ].map((fragment) => installPs1Text.indexOf(fragment));
  assert.ok(gate.every((position, i) => position >= 0 && (i === 0 || position > gate[i - 1])),
    "archive authentication and native verification must precede use of the controlled tree");
  const common = readSource("common.ps1");
  assert.match(common, /Get-FileHash -LiteralPath \$Daemon[\s\S]*& \$Daemon --check-upgrade-ledger \$ledger \$Prefix/);
  const service = readSource("nexcab-service.ps1");
  assert.match(service, /\[ValidateSet\('start', 'stop', 'status', 'enable', 'disable'\)\]/);
  if (!service.includes("function Assert-PlainFile") || !service.includes("ReparsePoint")) {
    throw new Error("nexcab-service.ps1 lacks the pre-load plain-file check");
  }
  if (!service.includes("common.ps1 digest does not match manifest.json")) {
    throw new Error("nexcab-service.ps1 does not verify common.ps1 against the installed manifest");
  }
  assert.match(service, /nexcab-upgrade-incomplete[\s\S]*Assert-NexcabCompletedLedger/);
  assert.match(service, /@\('start', 'enable'\)\) \{ Assert-StartAllowed \$segments \}/);
  const serviceDot = service.indexOf(". $commonPath");
  const serviceDigestGate = service.indexOf("common.ps1 digest does not match manifest.json");
  if (!(serviceDigestGate > 0 && serviceDot > serviceDigestGate)) {
    throw new Error("nexcab-service.ps1 dot-sources common.ps1 before verifying its digest");
  }
});

test("native Windows build retains reproducible flags and adds static CRT", () => {
  const flags = [
    "--remap-path-prefix=C:\\build root=/src",
    "-C", "link-arg=/Brepro",
    "-C", "link-arg=/MAP:C:\\build root\\nexcab.map",
  ];
  const env = {
    CARGO_ENCODED_RUSTFLAGS: flags.join("\x1f"),
    RUSTFLAGS: "-C opt-level=1",
  };
  const configured = windowsBuildEnvironment(env);
  assert.deepEqual(configured.CARGO_ENCODED_RUSTFLAGS.split("\x1f"), [
    ...flags, "-C", "target-feature=+crt-static",
  ]);
  assert.equal(env.CARGO_ENCODED_RUSTFLAGS, flags.join("\x1f"));
  assert.deepEqual(windowsBuildEnvironment({ RUSTFLAGS: "-C link-arg=/Brepro" })
    .CARGO_ENCODED_RUSTFLAGS.split("\x1f"), ["-C", "link-arg=/Brepro", "-C", "target-feature=+crt-static"]);
  assert.equal(windowsBuildEnvironment({}).CARGO_ENCODED_RUSTFLAGS, "-C\x1ftarget-feature=+crt-static");
});

test("native Windows DLL check rejects direct and delayed CRT imports and incomplete tool output", () => {
  const report = (...lines) => [
    "Dump of file C:\\build\\nexcabd.exe", "", "File Type: EXECUTABLE IMAGE",
    "", "  Image has the following dependencies:", "", "    KERNEL32.dll",
    "    api-ms-win-core-synch-l1-2-0.dll", ...lines, "", "  Summary", "", "    1000 .data",
  ].join("\r\n");
  assert.doesNotThrow(() => checkWindowsRuntime("nexcabd.exe", report()));
  assert.throws(() => checkWindowsRuntime("nexcabd.exe", report(
    "    VCRUNTIME140.dll",
    "    api-ms-win-crt-runtime-l1-1-0.dll",
    "", "  Image has the following delay load dependencies:", "", "    UCRTBASE.dll",
  )), /nexcabd\.exe imports dynamic C runtime DLLs: VCRUNTIME140\.dll, api-ms-win-crt-runtime-l1-1-0\.dll, UCRTBASE\.dll/);
  assert.throws(() => checkWindowsRuntime("nexcabd.exe", report().split("  Summary")[0]),
    /could not read DLL dependencies from dumpbin for nexcabd\.exe/);
  assert.throws(() => checkWindowsRuntime("nexcabd.exe", "KERNEL32.dll"),
    /could not read DLL dependencies from dumpbin for nexcabd\.exe/);
  const dynamic = report("    VCRUNTIME140.dll", "  Image has the following delay load dependencies:", "    UCRTBASE.dll");
  assert.deepEqual(checkWindowsRuntime("nexcabd.exe", dynamic, "dynamic").delayedImports, ["UCRTBASE.dll"]);
  assert.throws(() => checkWindowsRuntime("nexcabd.exe", dynamic.replace("    UCRTBASE.dll", ""), "dynamic"),
    /could not read DLL dependencies/);
  assert.throws(() => checkWindowsRuntime("nexcabd.exe", report("    libstdc++-6.dll")), /dynamic C runtime/);
});

test("package CLI restricts CRT and alternative targets to their development recipes", async () => {
  const work = makeTempDir("package-targets");
  const mock = require.resolve("./fixtures/windows-inspection.cjs");
  const windowsGnu = "x86_64-pc-windows-gnu";
  const msvc = "x86_64-pc-windows-msvc";
  const linuxGnu = "x86_64-unknown-linux-gnu";
  for (const name of ["nexcab.exe", "nexcabd.exe"]) fs.writeFileSync(path.join(work, name), "placeholder");
  const invoke = (platform, args, channel = "dev", out = "dist") => run(process.execPath, [
    "--require", mock, PACKAGE_JS, "--platform", platform, "--out", path.join(work, out), "--offline", ...args,
  ], { env: { ...process.env, NEXCAB_RELEASE_CHANNEL: channel, NEXCAB_PACKAGE_TEST_BIN_DIR: work } });
  for (const [platform, args, error] of [
    ["windows", ["--target", linuxGnu], /unsupported target/],
    ["windows", ["--target", windowsGnu, "--crt", "static"], /requires a Windows MSVC build/],
    ["linux", ["--target", linuxGnu, "--crt", "dynamic"], /requires a Windows MSVC build/],
    ["windows", ["--target", msvc, "--crt", "wrong"], /requires a Windows MSVC build/],
    ["windows", ["--bin-dir", work, "--crt", "dynamic"], /requires a Windows MSVC build/],
  ]) {
    const result = invoke(platform, args);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, error);
  }
  for (const channel of ["candidate", "release"]) {
    for (const [platform, args] of [
      ["linux", ["--target", linuxGnu]],
      ["windows", ["--target", windowsGnu]],
      ["windows", ["--target", msvc, "--crt", "dynamic"]],
    ]) {
      const result = invoke(platform, args, channel);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /require native Linux musl or Windows MSVC with static CRT|GNU packaging requires a cross-build/);
    }
  }
  assert.equal(fs.existsSync(path.join(work, "dist")), false);

  const dynamicArgs = ["--target", msvc, "--crt", "dynamic"];
  const result = invoke("windows", dynamicArgs);
  assert.equal(result.status, 0, result.stderr);
  const archive = path.join(work, "dist", "nexcab-0.1.0-windows-x86_64.zip");
  const bytes = fs.readFileSync(archive);
  const sidecar = fs.readFileSync(archive + ".sha256");
  const entries = new Map((await readZip(bytes)).map(({ name, data }) => [name, data]));
  const manifest = JSON.parse(entries.get("manifest.json"));
  assert.equal(manifest.source.build.crt, "dynamic");
  assert.equal(manifest.source.build.target, msvc);
  assert.deepEqual(manifest.source.binaries, { nexcab: null, nexcabd: null });
  assert.match(entries.get("DEPENDENCIES.md").toString(), /普通导入：vcruntime140\.dll\n  延迟导入：ws2_32\.dll/);
  const repeat = invoke("windows", dynamicArgs);
  assert.equal(repeat.status, 0, repeat.stderr);
  assert.deepEqual(fs.readFileSync(archive), bytes);
  assert.deepEqual(fs.readFileSync(archive + ".sha256"), sidecar);

  if (process.platform !== "win32") {
    const gnu = invoke("windows", ["--target", windowsGnu], "dev", "gnu");
    assert.equal(gnu.status, 0, gnu.stderr);
    const gnuArchive = path.join(work, "gnu", path.basename(archive));
    const gnuEntries = new Map((await readZip(fs.readFileSync(gnuArchive))).map(({ name, data }) => [name, data]));
    const gnuManifest = JSON.parse(gnuEntries.get("manifest.json"));
    assert.equal(gnuManifest.source.build.target, windowsGnu);
    assert.equal(gnuManifest.source.build.cross, true);
    assert.equal(Object.hasOwn(gnuManifest.source.build, "crt"), false);
    const dependencies = gnuEntries.get("DEPENDENCIES.md").toString();
    assert.match(dependencies, /Fixture MinGW notice/);
    assert.match(dependencies, /x86_64-pc-windows-gnu   Rust 1\.100\.0/);
    assert.match(dependencies, /Rust 标准库与随附源代码/);
    assert.match(dependencies, /普通导入：msvcrt\.dll\n  延迟导入：libwinpthread-1\.dll/);
    assert.doesNotMatch(dependencies, /Windows MSVC 目标|静态链接 Visual C\+\+|静态通用 C 运行库/);
  }
});

test("windows package builds, verifies and ships the expected entries", async () => {
  const work = makeTempDir("package-windows");
  // Only the LLVM report for the two placeholder executables is synthetic.
  const fakeBin = path.join(work, "fake-bin");
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.writeFileSync(path.join(fakeBin, "nexcab.exe"), "placeholder");
  fs.writeFileSync(path.join(fakeBin, "nexcabd.exe"), "placeholder");
  const args = [
    PACKAGE_JS,
    "--platform",
    "windows",
    "--arch",
    "x86_64",
    "--out",
    path.join(work, "dist"),
    "--bin-dir",
    fakeBin,
    "--skip-build",
    "--version",
    "0.1.0",
  ];
  const obsolete = run("node", [...args, "--windows-upgrade-archives", work]);
  assert.notEqual(obsolete.status, 0);
  assert.match(obsolete.stderr, /unknown argument: --windows-upgrade-archives/);
  assert.equal(fs.existsSync(path.join(work, "dist")), false);

  const rejected = run("node", args);
  assert.notEqual(rejected.status, 0, "placeholders must fail actual binary inspection");
  assert.match(rejected.stderr, /llvm-readobj/);
  assert.equal(fs.existsSync(path.join(work, "dist")), false);
  const built = run("node", ["--require", require.resolve("./fixtures/windows-inspection.cjs"), ...args]);
  if (built.status !== 0) throw new Error(`windows packaging failed: ${built.stderr}`);
  const archive = path.join(work, "dist", "nexcab-0.1.0-windows-x86_64.zip");
  const verified = verifyArchive(archive, ["--platform", "windows", "--arch", "x86_64"]);
  if (verified.status !== 0) throw new Error(`windows verify failed: ${verified.stderr}`);

  const entries = await readZip(fs.readFileSync(archive));
  const files = new Map(entries.map((entry) => [entry.name, entry]));
  assert.equal(files.size, entries.length);
  for (const entry of entries) {
    assert.equal(entry.mtime.toISOString(), "1980-01-01T00:00:00.000Z", entry.name);
  }
  const readText = (name) => {
    assert.ok(files.has(name), `windows package is missing ${name}`);
    return files.get(name).data.toString("utf8");
  };
  const readme = readText("README.md");
  const dependencies = readText("DEPENDENCIES.md");
  assert.match(readme, /独立受信渠道.*SHA-256[\s\S]*Get-FileHash[\s\S]*Expand-Archive[\s\S]*& \.\\install\.ps1 -ArchivePath .* -ExpectedSha256 .* -NoService/);
  assert.match(readme, /仅使用其解包树校验与安装，不读取或比较执行目录/);
  assert.doesNotMatch(readme, /逐文件比对当前脚本目录|无写入|powershell .* -File|\.sh\b/);
  assert.match(readme, /& \.\\bin\\nexcab\.exe update --archive .*--expected-sha256[\s\S]*\.\\bin\\nexcab\.exe update --status/);
  assert.match(readme, /`--restore`[\s\S]*--restore-prefix` 和 `--restore-home/);
  const windowsPaths = [
    "$base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\\Local' }",
    "$program = Join-Path $base 'Programs\\nexcab'",
    "$dataHome = if ($env:NEXCAB_HOME) { $env:NEXCAB_HOME } else { Join-Path $env:USERPROFILE '.nexcab' }",
    '& "$program\\bin\\nexcabd.exe" --home $dataHome',
    '& "$program\\bin\\nexcab.exe" status',
    '& "$program\\service\\diagnose.ps1"',
  ];
  assert.ok(readme.includes(windowsPaths.join("\n")), "Windows README should follow the installer path rules");
  assert.ok(readme.includes("先重新执行设置 `$base` 和 `$program` 的两行"));
  assert.match(readme, /启动既有安装时以安装记录中的路径为准，即使此前从未显式指定过 home/);
  assert.match(readme, /卸载保留 home/);
  assert.match(readme, /卸载会删除安装记录；省略非空 `-HomeDir` 且未设置 `NEXCAB_HOME` 时，重装默认使用 `%USERPROFILE%\\\.nexcab`/);
  assert.match(readme, /旧默认路径 `%LOCALAPPDATA%\\nexcab\\home` 不会自动迁移/);
  assert.match(readme, /-HomeDir '<实际 home 路径>'`（或设置 `NEXCAB_HOME` 指向它）/);
  assert.match(readme, /程序目录与 home 须位于本机固定 NTFS 卷，安装和卸载均适用/);
  checkReadmeInstallGuidance(readme);
  assert.match(dependencies, /Windows 安装使用 PowerShell[\s\S]*本机固定 NTFS 卷[\s\S]*\.NET Framework v4 的 csc\.exe/);
  assert.match(dependencies, /两个程序从 --bin-dir 导入/);
  assert.match(dependencies, /普通导入：kernel32\.dll\n  延迟导入：无/);
  assert.match(dependencies, /Rust 标准库与随附源代码/);
  assert.doesNotMatch(dependencies, /由打包器原生构建|静态链接 Visual C\+\+|14\.44\.35207|10\.0\.26100\.0/);
  assert.match(dependencies, /离线升级和恢复均无需安装 Node\.js、npm、Python 或 Rust 工具链/);
  assert.doesNotMatch(dependencies, /Koffi|glibc|flock/);
  assert.match(dependencies, /^pageant \S+ \| x86_64-pc-windows-msvc, x86_64-pc-windows-gnu \| Apache-2\.0 \|/m);
  assert.ok(dependencies.includes(fs.readFileSync(path.join(REPO_ROOT, "scripts", "build", "packaging", "THIRD-PARTY-NOTICES.txt"), "utf8")));
  const expected = new Set([
    "bin/nexcab.exe",
    "bin/nexcabd.exe",
    "install.ps1",
    "uninstall.ps1",
    "nexcab-service.ps1",
    "diagnose.ps1",
    "common.ps1",
    "NexCabService.cs",
    "README.md",
    "DEPENDENCIES.md",
    "LICENSE",
  ]);
  const manifest = JSON.parse(readText("manifest.json"));
  assert.equal(manifest.source.build.binary_source, "bin-dir");
  assert.equal(manifest.source.build.target, null);
  assert.equal(manifest.source.build.cross, true);
  assert.deepEqual(manifest.source.binaries, { nexcab: null, nexcabd: null });
  assert.doesNotMatch(manifest.source.build.args, /[/\\]/);
  assert.equal(Object.hasOwn(manifest, "upgrade"), false);
  assert.deepEqual(new Set(manifest.files.map((entry) => entry.path)), expected);
  assert.equal(manifest.files.length, expected.size);
  assert.deepEqual(new Set(files.keys()), new Set([...expected, "manifest.json", "SHA256SUMS"]));
  for (const entry of manifest.files) {
    const archived = files.get(entry.path);
    assert.equal(archived.type, "file", entry.path);
    assert.equal(archived.data.length, entry.size, entry.path);
    assert.equal(sha256(archived.data), entry.sha256, entry.path);
    const mode = entry.path.startsWith("bin/") || entry.path.endsWith(".ps1") ? "0755" : "0644";
    assert.equal(entry.mode, mode, entry.path);
    assert.equal((archived.attributes >>> 16) & 0o7777, parseInt(mode, 8), entry.path);
  }
  assert.deepEqual(files.get("LICENSE").data, fs.readFileSync(path.join(REPO_ROOT, "LICENSE")));
  const sums = [...expected, "manifest.json"].map((name) => `${sha256(files.get(name).data)}  ${name}`).sort();
  assert.equal(readText("SHA256SUMS"), `${sums.join("\n")}\n`);
  assert.equal(fs.readFileSync(`${archive}.sha256`, "utf8"),
    `${sha256(fs.readFileSync(archive))}  ${path.basename(archive)}\n`);

  // Text sanity of the PowerShell/C# sources (no Windows host here).
  const readSource = (name) =>
    fs.readFileSync(path.join(REPO_ROOT, "scripts", "build", "packaging", "windows", name), "utf8");
  const installPs1 = readSource("install.ps1");
  for (const fragment of [
    "NexCabDaemon",
    "LOCALAPPDATA",
    "Invoke-CimMethod",
    "Win32_Service",
    "ReturnValue",
    "-Credential",
    "WindowsIdentity]::GetCurrent().Name",
    "ConvertFrom-Json",
    "ExpectedSha256",
    "Discard-Stage",
    "ToBase64String",
    "UTF8Encoding",
    "common.ps1",
    "Test-BuiltinServiceAccount",
  ]) {
    if (!installPs1.includes(fragment)) {
      throw new Error(`install.ps1 is missing expected fragment: ${fragment}`);
    }
  }
  if (/New-Service\s+-Name/.test(installPs1)) {
    throw new Error(
      "install.ps1 still calls the PowerShell 7-only New-Service cmdlet; registration must work on Windows PowerShell 5.1 via Win32_Service.Create",
    );
  }
  if (installPs1.includes("sc.exe create")) {
    throw new Error(
      "install.ps1 still registers the service with sc.exe create, which defaults to LocalSystem",
    );
  }
  if (/-Encoding\s+ascii/.test(installPs1)) {
    throw new Error(
      "install.ps1 still writes the install record as ASCII; non-ASCII paths must round-trip losslessly",
    );
  }
  if (/^NEXCAB_(PREFIX|HOME)='/m.test(installPs1)) {
    throw new Error(
      "install.ps1 still writes quoted prefix/home values into the install record; they must be base64 encoded",
    );
  }
  const commonPs1 = readSource("common.ps1");
  for (const fragment of [
    "Split-ServiceCommandLine",
    "Test-ExactPath",
    "Test-BuiltinServiceAccount",
    "Assert-NexcabInstallLayout",
    "Read-NexcabInstallRecord",
    "FromBase64String",
    "UTF8Encoding",
    "GetFullPath",
    "OrdinalIgnoreCase",
  ]) {
    if (!commonPs1.includes(fragment)) {
      throw new Error(`common.ps1 is missing expected fragment: ${fragment}`);
    }
  }
  const uninstallPs1 = readSource("uninstall.ps1");
  for (const fragment of [
    "NexCabDaemon",
    "Win32_Service",
    "sc.exe delete",
    "NexCabService.exe",
    "Split-ServiceCommandLine",
    "Test-ExactPath",
    "Read-NexcabInstallRecord",
    "common.ps1",
    "pass -HomeDir '$HomeDir'",
    "or set NEXCAB_HOME to that path",
    "When neither a non-empty -HomeDir nor a non-empty NEXCAB_HOME is provided",
    "home (%LOCALAPPDATA%\\nexcab\\home)",
    "no home directory exists at $HomeDir; nothing to preserve",
  ]) {
    if (!uninstallPs1.replace(/\s+/g, " ").includes(fragment)) {
      throw new Error(`uninstall.ps1 is missing expected fragment: ${fragment}`);
    }
  }
  if (uninstallPs1.includes("reused automatically on the next start")) {
    throw new Error("uninstall.ps1 must not claim the preserved home is reused without -HomeDir");
  }
  // Ownership must be an exact comparison, never a substring check.
  if (/IndexOf\(\$Prefix/.test(uninstallPs1)) {
    throw new Error(
      "uninstall.ps1 still uses a substring check (IndexOf($Prefix)) for service ownership",
    );
  }
  if (!/Test-ExactPath\s+\$segments\[0\]\s+\$expectedWrapper/.test(uninstallPs1)) {
    throw new Error(
      "uninstall.ps1 lacks the exact wrapper path comparison against the parsed service image",
    );
  }
  const servicePs1 = readSource("nexcab-service.ps1");
  for (const fragment of [
    "NexCabDaemon",
    "StartName",
    "Split-ServiceCommandLine",
    "Test-ExactPath",
    "common.ps1",
    "Assert-OwnedService",
  ]) {
    if (!servicePs1.includes(fragment)) {
      throw new Error(`nexcab-service.ps1 is missing expected fragment: ${fragment}`);
    }
  }
  if (/IndexOf\(\$programDir/.test(servicePs1)) {
    throw new Error(
      "nexcab-service.ps1 still uses a substring check for service ownership",
    );
  }
  if (/dedicated account/.test(servicePs1)) {
    throw new Error(
      "nexcab-service.ps1 still mentions a dedicated service account; only the installing user is supported",
    );
  }
  const serviceCs = readSource("NexCabService.cs");
  for (const fragment of [
    "OnStart",
    "OnStop",
    "AllocConsole",
    "CTRL_BREAK_EVENT",
    "CREATE_NEW_PROCESS_GROUP",
    "CreateProcess",
    "SetConsoleCtrlHandler",
    "TerminateProcess",
    "did not become",
    "--home",
    "EventLog",
  ]) {
    if (!serviceCs.includes(fragment)) {
      throw new Error(`NexCabService.cs is missing expected fragment: ${fragment}`);
    }
  }
  assert.match(serviceCs, /if \(args\.Length != 2\)[\s\S]*daemonPath = args\[0\];\s*homePath = args\[1\];/);
  assert.doesNotMatch(serviceCs, /"--daemon"/);
  if (serviceCs.includes("BaseDirectory")) {
    throw new Error(
      "NexCabService.cs still derives the daemon path from its own directory",
    );
  }
  // The stop signal must be addressed to the daemon PID, never broadcast to
  // process group 0 (which would hit the wrapper's own group).
  if (/GenerateConsoleCtrlEvent\(\s*CTRL_BREAK_EVENT\s*,\s*0\s*\)/.test(serviceCs)) {
    throw new Error(
      "NexCabService.cs still broadcasts CTRL_BREAK_EVENT to process group 0",
    );
  }
  if (!/GenerateConsoleCtrlEvent\(\s*CTRL_BREAK_EVENT\s*,\s*childPid\s*\)/.test(serviceCs)) {
    throw new Error(
      "NexCabService.cs does not address CTRL_BREAK_EVENT to the daemon child PID",
    );
  }
  for (const name of [
    "common.ps1",
    "install.ps1",
    "uninstall.ps1",
    "nexcab-service.ps1",
    "diagnose.ps1",
    "NexCabService.cs",
  ]) {
    assertBalancedDelimiters(name, readSource(name));
  }
});

test("successor package descriptors only declare native upgrades", async () => {
  const work = makeTempDir("package-successor");
  const binDir = path.join(work, "bin");
  const outDir = path.join(work, "dist");
  const descriptorPath = path.join(work, "descriptor.json");
  fs.mkdirSync(binDir);
  for (const name of ["nexcab.exe", "nexcabd.exe"]) {
    fs.writeFileSync(path.join(binDir, name), "placeholder");
  }
  const args = [
    "--require", require.resolve("./fixtures/windows-inspection.cjs"),
    PACKAGE_JS, "--platform", "windows", "--out", outDir, "--bin-dir", binDir,
    "--skip-build", "--version", "0.1.1", "--upgrade", descriptorPath,
  ];
  const upgrade = {
    from_versions: ["0.1.0"],
    schema: { from: 1, to: 2 },
    migration: { driver: "builtin", plan: [{ version: 2, name: "marker", sql: "CREATE TABLE marker (id INTEGER)" }] },
    config: { transform: { set: { "daemon.gateway": "127.0.0.1:5080" } }, expect: { root_keys: ["daemon"] } },
  };
  for (const [descriptor, error] of [
    [{ upgrade, files: [{ src: "scripts/build/package.js", dest: "bin/helper.exe", mode: "0755" }] }, /cannot add package files/],
    [{ upgrade, files: [{ src: "scripts/build/package.js", dest: "upgrade/transform.js", mode: "0644" }] }, /cannot add package files/],
    [{ upgrade: { ...upgrade, migration: { ...upgrade.migration, driver: "migration/migrate.cjs" } } }, /driver 'builtin'/],
    [{ upgrade: { ...upgrade, config: { transform: "migration/transform.cjs" } } }, /declarative transform/],
    [{ upgrade: { ...upgrade, config: { transform: { set: { "gateway_auth.tokens": [] } } } } }, /daemon configuration keys/],
  ]) {
    fs.writeFileSync(descriptorPath, JSON.stringify(descriptor));
    const result = run("node", args);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, error);
    assert.equal(fs.existsSync(outDir), false);
  }

  // The upgrade engine validates migration semantics such as version continuity.
  for (const [index, declaration] of [
    upgrade,
    { ...upgrade, migration: { driver: "builtin", plan: [] }, config: { transform: { set: {} } } },
  ].entries()) {
    const output = path.join(outDir, String(index));
    args[args.indexOf("--out") + 1] = output;
    fs.writeFileSync(descriptorPath, JSON.stringify({ upgrade: declaration, files: [] }));
    const result = run("node", args);
    assert.equal(result.status, 0, result.stderr);
    const archive = path.join(output, "nexcab-0.1.1-windows-x86_64.zip");
    const entries = await readZip(fs.readFileSync(archive));
    const manifest = JSON.parse(entries.find((entry) => entry.name === "manifest.json").data);
    assert.deepEqual(manifest.upgrade, declaration);
    assert.deepEqual(entries.filter((entry) => entry.name.startsWith("bin/")).map((entry) => entry.name).sort(),
      ["bin/nexcab.exe", "bin/nexcabd.exe"]);
    assert.ok(!entries.some((entry) => entry.name.startsWith("upgrade/")));
    assert.equal(verifyArchive(archive).status, 0);
  }
});

test.after(() => {
  fs.rmSync(TMP_ROOT, { recursive: true, force: true });
});

test("Linux package maintenance requires a complete ledger without a language runtime", async () => {
  const work = makeTempDir("native-ledger");
  const extract = extractArchive(copyLinuxPackage(path.join(work, "dist")), path.join(work, "extract"));
  const homeRoot = path.join(work, "user");
  const prefix = path.join(homeRoot, "prefix with spaces");
  const home = path.join(homeRoot, "home");
  const config = path.join(work, "config");
  const runtime = path.join(work, "runtime");
  await prepareHome(home);
  prepareRuntime(runtime);
  const log = path.join(work, "systemctl.log");
  const stubDir = makeSystemctlStub(work, "stubs", log);
  const runtimeUsed = path.join(work, "runtime-used");
  fs.writeFileSync(path.join(stubDir, "node"), '#!/bin/sh\n: > "$RUNTIME_USED"\nexit 99\n', { mode: 0o755 });
  const env = {
    ...process.env, HOME: homeRoot, XDG_CONFIG_HOME: config, XDG_RUNTIME_DIR: runtime,
    PATH: `${stubDir}:${process.env.PATH}`, RUNTIME_USED: runtimeUsed,
  };
  const installation = path.join(prefix, "lib", "nexcab");
  const state = path.join(prefix, "lib", "nexcab-upgrade-state", ".upgrade-state.json");
  const args = ["--prefix", prefix, "--home", home];
  const reinstall = () => install({ extractDir: extract, args, env });
  const uninstall = () => run("bash", [path.join(extract, "uninstall.sh"), ...args], { env });
  const service = (action) => run("bash", [path.join(installation, "service", "nexcab-service.sh"), action], { env });
  const first = reinstall();
  assert.equal(first.status, 0, first.stderr);
  const direct = run(path.join(extract, "bin", "nexcab"), ["update", "--help"], { env });
  assert.equal(direct.status, 0, direct.stderr);
  assert.match(direct.stdout, /nexcab update --restore <DIR>/);

  const stamp = "2026-12-29T12:00:00Z";
  const step = { intent_at: stamp, result_at: stamp, outcome: "ok" };
  const incomplete = {
    tool: "nexcab update", prefix, home, opid: "native-ledger-test", phase: "completed",
    source: {}, target: {}, artifacts: {}, steps: { completed: step },
  };
  fs.writeFileSync(state, JSON.stringify(incomplete), { mode: 0o600 });
  for (const operation of [reinstall, uninstall, () => service("start"), () => service("enable")]) {
    const refused = operation();
    assert.notEqual(refused.status, 0, refused.stderr);
    assert.match(refused.stderr, /unfinished upgrade or invalid ledger/);
  }
  assert.equal(readStubLog(log), "");
  assert.ok(fs.existsSync(path.join(installation, "bin", "nexcabd")));

  const steps = Object.fromEntries(
    ["preflight", "stopped", "backed-up", "prepared", "migrated", "switched", "verified", "completed"]
      .map((name) => [name, step]),
  );
  fs.writeFileSync(state, JSON.stringify({ ...incomplete, steps }));
  const data = path.join(home, "data");
  fs.mkdirSync(data, { recursive: true, mode: 0o700 });
  const guard = path.join(data, ".nexcab-upgrade-incomplete");
  fs.writeFileSync(guard, "unfinished switch");
  for (const operation of [reinstall, uninstall, () => service("start"), () => service("enable")]) {
    const refused = operation();
    assert.notEqual(refused.status, 0, refused.stderr);
    assert.match(refused.stderr, /incomplete/);
  }
  assert.equal(readStubLog(log), "");
  fs.unlinkSync(guard);

  for (const action of ["start", "enable"]) {
    const result = service(action);
    assert.equal(result.status, 0, result.stderr);
  }
  assert.match(readStubLog(log), /--user start nexcab.service/);
  assert.match(readStubLog(log), /--user enable nexcab.service/);
  const reinstalled = reinstall();
  assert.equal(reinstalled.status, 0, reinstalled.stderr);

  const daemon = path.join(installation, "bin", "nexcabd");
  const untrustedRan = path.join(work, "untrusted-daemon");
  fs.writeFileSync(daemon, `#!/bin/sh\n: > "${untrustedRan}"\nexit 0\n`);
  const tampered = service("start");
  assert.notEqual(tampered.status, 0);
  assert.match(tampered.stderr, /installed ledger checker digest differs/);
  assert.equal(fs.existsSync(untrustedRan), false);

  const removed = uninstall();
  assert.equal(removed.status, 0, removed.stderr);
  assert.equal(fs.existsSync(installation), false);
  assert.equal(fs.existsSync(runtimeUsed), false);
});
