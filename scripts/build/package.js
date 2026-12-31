#!/usr/bin/env node
// Offline package builder and verifier for NexCab distribution archives.
//
// Builds one archive per platform from a whitelist of packaged files:
//   node scripts/build/package.js --platform linux|windows [--arch x86_64]
//        [--offline] [--out <dir>] [--target <triple> [--crt static|dynamic] | --bin-dir <dir> [--skip-build] [--version <x.y.z>]] [--upgrade <descriptor.json>]
//   node scripts/build/package.js --verify <archive> [--platform linux|windows]
//        [--arch x86_64]
//
"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { readTarGz, readZip, validateZipEntries, writeTarGz, writeZip } = require("../lib/archive.js");
const { parseStrictJson } = require("../lib/metadata.js");
const { releaseUpgrade } = require("../lib/upgrade.js");

const { build, getSource, parseWorkspace, windowsBuildEnvironment } = require("./build.js");
const { checkWindowsRuntime, inspectBinary } = require("./inspect.js");

const REPO_ROOT = path.resolve(__dirname, "../..");
const VALID_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]*$/;
const WINDOWS_TARGET = "x86_64-pc-windows-msvc";
const WINDOWS_GNU = "x86_64-pc-windows-gnu";
const LINUX_MUSL = "x86_64-unknown-linux-musl";
const LINUX_GNU = "x86_64-unknown-linux-gnu";

class PackageError extends Error {}

function fail(message) {
  throw new PackageError(message);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd || REPO_ROOT,
    encoding: "utf8",
    timeout: 30_000,
    input: options.input,
    maxBuffer: 64 * 1024 * 1024,
    env: options.env || process.env,
  });
  if (result.error) {
    fail(`failed to run ${command}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || "").trim();
    fail(`${command} ${args.join(" ")} exited with ${result.status}${detail ? `: ${detail.slice(0, 2000)}` : ""}`);
  }
  return result.stdout;
}

function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function fileSha256(filePath) {
  return sha256(fs.readFileSync(filePath));
}

// Bind local development packages to the files actually used. A dirty bit
// cannot distinguish two different edits on the same commit. Include only
// repository paths, never absolute checkout names, mtimes or host permissions.
function inputDigest(controlled, root = REPO_ROOT) {
  if (!fs.existsSync(path.join(root, ".git"))) {
    if (controlled) fail("a complete Git checkout is required");
    return null;
  }
  const env = { ...process.env, GIT_OPTIONAL_LOCKS: "0" };
  const files = run("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { env, cwd: root });
  const names = [...new Set(files.split("\0").filter(Boolean))].sort();
  if (controlled) {
    // A clean porcelain status can still hide checkout filters, sparse paths
    // and assume-unchanged entries. Compare physical bytes to the committed tree.
    const entries = run("git", ["ls-tree", "-rz", "HEAD"], { env, cwd: root }).split("\0").filter(Boolean);
    const expected = new Map(entries.map((entry) => {
      const match = /^100(?:644|755) blob ([a-f0-9]+)\t([^\r\n]+)$/.exec(entry);
      if (!match) fail("unexpected object in the distribution source tree");
      return [match[2], match[1]];
    }));
    if (names.length !== expected.size || names.some((name) => !expected.has(name))) {
      fail("incomplete distribution checkout");
    }
    const actual = run("git", ["hash-object", "--no-filters", "--stdin-paths"], {
      env, cwd: root, input: names.join("\n") + "\n",
    }).trim().split(/\r?\n/);
    if (actual.length !== names.length || actual.some((id, index) => id !== expected.get(names[index]))) {
      fail("source files differ from the committed bytes; check Git checkout filters and line endings");
    }
  }
  const digest = crypto.createHash("sha256");
  for (const name of names) {
    const file = path.join(root, name);
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat && !controlled) continue; // Locally deleted tracked file.
    if (!stat?.isFile()) fail("source inputs must be regular files");
    digest.update(name).update("\0").update(fileSha256(file)).update("\0");
  }
  return digest.digest("hex");
}

function parseArgs(argv) {
  const options = {
    platform: null,
    arch: null,
    out: null,
    binDir: null,
    skipBuild: false,
    version: null,
    verify: null,
    upgrade: null,
    target: null,
    crt: undefined,
    offline: false,
  };
  const seen = new Set();
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (seen.has(argument)) fail(`duplicate option: ${argument}`);
    seen.add(argument);
    const needValue = () => {
      index += 1;
      if (!argv[index] || argv[index].startsWith("--")) fail(`option ${argument} requires a value`);
      return argv[index];
    };
    switch (argument) {
      case "--target":
        options.target = needValue();
        break;
      case "--crt":
        options.crt = needValue();
        break;
      case "--offline":
        options.offline = true;
        break;
      case "--platform":
        options.platform = needValue();
        break;
      case "--arch":
        options.arch = needValue();
        break;
      case "--out":
        options.out = needValue();
        break;
      case "--bin-dir":
        options.binDir = needValue();
        break;
      case "--skip-build":
        options.skipBuild = true;
        break;
      case "--version":
        options.version = needValue();
        break;
      case "--verify":
        options.verify = needValue();
        break;
      case "--upgrade":
        options.upgrade = needValue();
        break;
      case "--help":
      case "-h":
        console.log(
          "Usage: node scripts/build/package.js --platform linux|windows [--arch <arch>] " +
            "[--offline] [--out <dir>] [--target <triple> [--crt static|dynamic] | --bin-dir <dir> [--skip-build] [--version <x.y.z>]] [--upgrade <descriptor.json>]\n" +
            "       node scripts/build/package.js --verify <archive> [--platform <platform>] [--arch <arch>]",
        );
        process.exit(0);
        break;
      default:
        fail(`unknown argument: ${argument}`);
    }
  }
  if (options.verify && [...seen].some((flag) => !["--platform", "--arch", "--verify"].includes(flag))) {
    fail("--verify accepts only --platform and --arch");
  }
  return options;
}

// Imported binaries are private development fixtures. Their target and compiler
// cannot be attested by examining the local packaging toolchain.
async function prebuilt(options) {
  const { channel, git } = getSource();
  if (channel !== "dev") fail("--bin-dir is permitted only for dev");
  if (options.target) fail("--target cannot attest the origin of --bin-dir");
  const platform = options.platform;
  const cross = platform === "windows" && process.platform !== "win32";
  if (platform === "linux" && process.platform !== "linux") fail("inspect Linux binaries on Linux");
  const binaries = {};
  for (const name of ["nexcab", "nexcabd"]) {
    const file = path.resolve(options.binDir, name + (platform === "windows" ? ".exe" : ""));
    if (!fs.lstatSync(file, { throwIfNoEntry: false })?.isFile()) fail(`--bin-dir is missing a regular ${name}`);
    binaries[name] = file;
  }
  const metadata = await parseWorkspace({ offline: options.offline });
  return {
    platform, channel, git, binaries, cross, metadata, target: null,
    versions: { nexcab: null, nexcabd: null }, buildArgs: "prebuilt binaries from --bin-dir",
    toolchain: { rustc: null, cargo: null },
  };
}

function stageBinaries(staging, result) {
  const { binaries, versions, platform, cross, target } = result;
  const windows = platform === "windows";
  const names = [];
  const inspections = {};
  for (const [key, file] of Object.entries(binaries)) {
    const name = key + (windows ? ".exe" : "");
    const staged = path.join(staging, "bin", name);
    fs.copyFileSync(file, staged, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(staged, 0o755);
    inspections[name] = inspectBinary(staged, {
      platform, cross, staticLinux: target === LINUX_MUSL, crt: result.crt,
      target: target ?? (windows ? WINDOWS_TARGET : LINUX_GNU),
    });
    names.push([key, staged]);
  }
  if (cross) return inspections;
  // Inspect both files before executing either, then verify the staged bytes.
  let display;
  for (const [key, staged] of names) {
    // Temporary filesystems may forbid execution. Only run the already
    // inspected source; the bytes copied into the archive must stay identical.
    const input = binaries[key];
    const digest = fileSha256(staged);
    if (fileSha256(input) !== digest) fail("staged binary changed before version check");
    const line = run(input, ["--version"]).replace(/\r?\n$/, "");
    if (fileSha256(input) !== digest) fail("binary changed during version check");
    const match = /^(nexcab|nexcabd) ([0-9A-Za-z.+-]+)$/.exec(line);
    if (match?.[1] !== key || (display && display !== match[2]) ||
        (target !== null && line !== versions[key])) fail(`unexpected version from staged ${key}`);
    display = match[2];
    versions[key] = line;
  }
  return inspections;
}

function isSafePackageRelative(name) {
  if (typeof name !== "string" || !name || name.includes("\0") || name.includes("\\") || /^[A-Za-z]:/.test(name)) return false;
  return name.split("/").every((part) => part !== "" && part !== "." && part !== "..");
}

function hasOnlyFields(value, fields) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).every((key) => fields.includes(key));
}

// Successor upgrades can declare native migration and configuration steps.
// No declaration can add members to the distribution inventory.
function loadUpgradeDescriptor(descriptorPath) {
  if (!descriptorPath) return null;
  if (!fs.lstatSync(descriptorPath, { throwIfNoEntry: false })?.isFile()) {
    fail(`upgrade descriptor not found or unsafe: ${descriptorPath}`);
  }
  let descriptor;
  try {
    descriptor = parseStrictJson(fs.readFileSync(descriptorPath));
  } catch (error) {
    fail(`upgrade descriptor is not valid JSON: ${error.message}`);
  }
  if (!hasOnlyFields(descriptor, ["upgrade", "files"])) {
    fail("upgrade descriptor must be an object with only 'upgrade' and optional empty 'files'");
  }
  if (Object.hasOwn(descriptor, "files") && (!Array.isArray(descriptor.files) || descriptor.files.length !== 0)) {
    fail("upgrade descriptor cannot add package files");
  }
  const { upgrade } = descriptor;
  if (!hasOnlyFields(upgrade, ["from_versions", "schema", "migration", "config"])
      || !Array.isArray(upgrade.from_versions) || !upgrade.from_versions.every((version) => typeof version === "string")
      || !hasOnlyFields(upgrade.schema, ["from", "to"])
      || !Number.isInteger(upgrade.schema.from) || !Number.isInteger(upgrade.schema.to)) {
    fail("upgrade descriptor requires an 'upgrade' object with from_versions and schema {from, to}");
  }
  if (Object.hasOwn(upgrade, "migration")) {
    const { migration } = upgrade;
    if (!hasOnlyFields(migration, ["driver", "plan"]) || migration.driver !== "builtin"
        || !Array.isArray(migration.plan) || !migration.plan.every((step) => (
          hasOnlyFields(step, ["version", "name", "sql"]) && Number.isInteger(step.version)
          && typeof step.name === "string" && typeof step.sql === "string"
        ))) {
      fail("upgrade migration requires driver 'builtin' and a declarative plan");
    }
  }
  if (Object.hasOwn(upgrade, "config")) {
    const { config } = upgrade;
    const daemonKeys = ["name", "port", "listen", "mode", "gateway", "tcp_pool"].map((key) => `daemon.${key}`);
    if (!hasOnlyFields(config, ["transform", "expect"]) || !hasOnlyFields(config.transform, ["set"])
        || !hasOnlyFields(config.transform.set, daemonKeys)) {
      fail("upgrade config requires a declarative transform {set} with daemon configuration keys");
    }
    if (Object.hasOwn(config, "expect") && (!hasOnlyFields(config.expect, ["root_keys"])
        || !Array.isArray(config.expect.root_keys) || !config.expect.root_keys.every((key) => typeof key === "string"))) {
      fail("upgrade config expect requires a root_keys array of strings");
    }
  }
  return upgrade;
}

function packagedFileList(platform, staging) {
  const files = [];
  const record = (relative, mode) => {
    const target = path.join(staging, relative);
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) fail(`refusing to package a symlink: ${target}`);
    if (!stat.isFile()) fail(`packaging source is not a regular file: ${target}`);
    const data = fs.readFileSync(target);
    files.push({
      path: relative,
      type: (mode & 0o111) !== 0 ? "exec" : "file",
      mode: mode.toString(8).padStart(4, "0"),
      size: data.length,
      sha256: sha256(data),
    });
  };
  const push = (relative, source, mode) => {
    if (!fs.existsSync(source)) fail(`packaging source missing: ${source}`);
    const stat = fs.lstatSync(source);
    if (stat.isSymbolicLink()) fail(`refusing to package a symlink: ${source}`);
    if (!stat.isFile()) fail(`packaging source is not a regular file: ${source}`);
    const data = fs.readFileSync(source);
    const target = path.join(staging, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, data, { mode });
    fs.chmodSync(target, mode);
    record(relative, mode);
  };
  const linuxScript = (name) =>
    push(name, path.join(__dirname, "packaging", "linux", name), 0o755);
  const windowsScript = (name) =>
    push(name, path.join(__dirname, "packaging", "windows", name), 0o755);
  if (platform === "linux") {
    for (const name of ["common.sh", "install.sh", "uninstall.sh", "nexcab-service.sh", "diagnose.sh"]) {
      linuxScript(name);
    }
  } else {
    for (const name of ["install.ps1", "uninstall.ps1", "nexcab-service.ps1", "diagnose.ps1", "common.ps1"]) {
      windowsScript(name);
    }
    push("NexCabService.cs", path.join(__dirname, "packaging", "windows", "NexCabService.cs"), 0o644);
  }
  push("LICENSE", path.join(REPO_ROOT, "LICENSE"), 0o644);
  push("README.md", path.join(staging, "README.md"), 0o644);
  push("DEPENDENCIES.md", path.join(staging, "DEPENDENCIES.md"), 0o644);
  // The binaries were copied into staging by the caller.
  const suffix = platform === "windows" ? ".exe" : "";
  record(`bin/nexcab${suffix}`, 0o755);
  record(`bin/nexcabd${suffix}`, 0o755);
  return files;
}

function readmeText(version, channel, platform, arch) {
  const name = `nexcab-${version}-${platform}-${arch}`;
  const windows = platform === "windows";
  return `# NexCab ${version} 离线安装包（${platform}/${arch}）

NexCab 提供 Linux 和 Windows 的 x86_64 离线安装包。本包的构建渠道为 ${channel}。
请使用同一安装包 \`bin/\` 中的 \`nexcab\` 命令行程序和 \`nexcabd\` 守护进程。
包内还提供安装、卸载、服务控制和诊断脚本。依赖与许可证见 \`DEPENDENCIES.md\`。

## 安装

首次安装请使用全新的程序和数据目录。开发原型和候选版（RC）请继续使用各自隔离的程序和数据目录。

先从独立受信渠道取得归档的 SHA-256，再验证归档后解压并执行入口脚本。
同下载渠道的 \`.sha256\` 及包内 \`manifest.json\`、\`SHA256SUMS\` 提供完整性检查，
不能替代独立取得的摘要。请在自己控制的目录操作，并替换示例中的摘要占位值。
${windows ? `
程序目录与 home 须位于本机固定 NTFS 卷，安装和卸载均适用。
在 Windows PowerShell 5.1 或 PowerShell 7 会话中执行：

\`\`\`powershell
$archive = '${name}.zip'
$expected = 'REPLACE_WITH_TRUSTED_SHA256'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) {
    throw 'Archive SHA-256 mismatch'
}
$null = New-Item -ItemType Directory -Path '${name}' -ErrorAction Stop
Expand-Archive -LiteralPath $archive -DestinationPath '${name}' -ErrorAction Stop
Set-Location -LiteralPath '${name}' -ErrorAction Stop
& .\\install.ps1 -ArchivePath "..\\$archive" -ExpectedSha256 $expected -NoService
\`\`\`

\`-NoService\` 无需管理员或服务包装器编译。如需安装服务，在管理员会话执行同一安装
命令时，用 \`-Credential (Get-Credential)\` 替换 \`-NoService\`。凭据必须是当前安装
用户，且该用户须拥有“作为服务登录”权限；内置系统账户与专用跨账户服务账户均拒绝。
程序默认位于 \`%LOCALAPPDATA%\\Programs\\nexcab\`，用 \`-Prefix\` 更改安装位置。
安装器依次采用 \`-HomeDir\`、非空的 \`NEXCAB_HOME\`、\`%USERPROFILE%\\.nexcab\`，与前台守护进程默认 home 一致。
若 \`LOCALAPPDATA\` 为空或未设置，安装器使用 \`%USERPROFILE%\\AppData\\Local\` 计算默认程序目录。
安装记录和服务固定使用选定的目录。重装时须与原记录一致。` : `
用普通用户执行，prefix 与 NexCab home 必须位于该用户的主目录下：

\`\`\`sh
archive='${name}.tar.gz'
expected='REPLACE_WITH_TRUSTED_SHA256'
printf '%s  %s\\n' "$expected" "$archive" | sha256sum -c - &&
    mkdir '${name}' &&
    tar -xzf "$archive" -C '${name}' &&
    cd '${name}' &&
    ./install.sh --archive "../$archive" --expected-sha256 "$expected" --no-service
\`\`\`

程序位于 \`<prefix>/lib/nexcab\`，默认前缀为 \`$HOME/.local\`。\`--prefix\` 只改变程序安装位置。
安装器和前台启动的 \`nexcabd\` 依次采用 \`--home\`、非空的 \`NEXCAB_HOME\`、\`$HOME/.nexcab\`。
安装记录和 systemd 用户服务固定使用安装时选定的 home。安装与卸载需要 \`flock\`。
需要用户服务时省略 \`--no-service\`，可加 \`--enable-now\` 启用并启动本工具管理的单元。
服务单元须位于 home 之外。生成单元时，程序和 home 路径请避开双引号、反斜杠、
\`%\`、\`\${\` 和 \`$$\`。`}

上例的安装入口将归档复制到全新受控临时目录，对该副本核对摘要和成员后解包，
仅使用其解包树校验与安装，不读取或比较执行目录的包内容。摘要不匹配会在写入
程序文件或操作服务之前拒绝；退出处理会清理临时副本。入口脚本本身须先按上述
步骤取得信任。安装可能写入升级状态目录与锁，${windows ? "并获取已有的 home 实例锁" : "也可能在已有 home/data 中创建实例锁"}。
缺失的 home 由守护进程首次启动时创建；业务数据由守护进程管理。

## 启动、诊断与卸载

以下使用默认路径。用前台方式启动后，在同一用户的另一终端查询状态；停止前台
进程按 Ctrl+C。${windows ? `Windows 前台进程须附加到控制台。安装器与直接启动时未指定 \`--home\` 且未设置非空 \`NEXCAB_HOME\` 的守护进程都默认采用 \`%USERPROFILE%\\.nexcab\`。下面按安装时的环境选择程序位置和 home；以下示例用于全新默认安装，启动既有安装时以安装记录中的路径为准，即使此前从未显式指定过 home。环境已变更或安装时显式指定过目录时，请使用安装记录中的路径。在另一终端查询状态或运行诊断前，先重新执行设置 \`$base\` 和 \`$program\` 的两行。` : `Linux 两个终端须使用相同且非空的 \`XDG_RUNTIME_DIR\`，其下 \`nexcab/admin.sock\` 的完整路径最多 107 字节。`}
${windows ? `
\`\`\`powershell
$base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\\Local' }
$program = Join-Path $base 'Programs\\nexcab'
$dataHome = if ($env:NEXCAB_HOME) { $env:NEXCAB_HOME } else { Join-Path $env:USERPROFILE '.nexcab' }
& "$program\\bin\\nexcabd.exe" --home $dataHome
& "$program\\bin\\nexcab.exe" status
& "$program\\service\\diagnose.ps1"
\`\`\`

注册服务后可调用安装目录 \`service\\nexcab-service.ps1\` 的 \`start\`、\`stop\`、
\`status\`。停止前台进程后，可在可信解包目录运行 \`& .\\uninstall.ps1\`；
已注册服务时须用管理员会话。` : `
\`\`\`sh
"$HOME/.local/lib/nexcab/bin/nexcabd"
"$HOME/.local/lib/nexcab/bin/nexcab" status
"$HOME/.local/lib/nexcab/service/diagnose.sh"
\`\`\`

使用自定义 home 时，在启动守护进程的终端将 \`NEXCAB_HOME\` 设为安装时的目录。
CLI 通过本机管理接口访问守护进程的别名。诊断脚本按安装记录显示 home。
使用 systemd 用户服务时，可调用安装目录 \`service/nexcab-service.sh\` 的
\`start\`、\`stop\`、\`status\`。停止前台进程后，可在可信解包目录运行
\`./uninstall.sh\`；仅程序安装用 \`./uninstall.sh --no-service\`。`}
守护进程日志在 \`<home>/logs/nexcabd.log\`，轮转副本位于同一目录。
卸载保留 home。${windows ? "使用自定义程序目录时，卸载需用 -Prefix 传入原值。省略 -HomeDir 时按安装记录定位 home。卸载会删除安装记录；省略非空 \`-HomeDir\` 且未设置 \`NEXCAB_HOME\` 时，重装默认使用 \`%USERPROFILE%\\.nexcab\`，旧默认路径 \`%LOCALAPPDATA%\\nexcab\\home\` 不会自动迁移。要复用已保留的 home，须传 \`-HomeDir '<实际 home 路径>'\`（或设置 \`NEXCAB_HOME\` 指向它）。" : "自定义前缀须用 \`--prefix\` 传入原值。卸载按安装记录定位 home，若传 \`--home\` 须与记录一致。"}

## 显式升级与隔离恢复

先验证目标版本的归档摘要，再使用解包目录中随包提供的 \`nexcab update\`。
请保留目标包与原归档，供预检、查询和恢复使用。离线升级由包内原生程序执行。
下面的升级示例用于已停止的纯程序实例，使用上节校验的归档与摘要。
若安装时指定了自定义前缀，每次操作都须用 \`--prefix\` 传入原值。显式指定 \`--home\` 时，须与安装记录一致。
${windows ? `
\`\`\`powershell
& .\\bin\\nexcab.exe update --archive "..\\$archive" --expected-sha256 $expected --no-service
& .\\bin\\nexcab.exe update --status
\`\`\`
` : `
\`\`\`sh
./bin/nexcab update --archive "../$archive" --expected-sha256 "$expected" --no-service
./bin/nexcab update --status
\`\`\`
`}
可加 \`--dry-run\` 先做预检。
\`--recover\` 只按现场证据处理受支持的中断状态，无法安全续作时转人工；
升级不会自动回滚。备份恢复使用 \`--restore\`，必须同时指定两个全新、
互不重叠且与现有安装隔离的 \`--restore-prefix\` 和 \`--restore-home\`。
${windows ? "" : `Linux 无服务升级和隔离恢复使用临时管理端点。执行前可用 \`TMPDIR\` 指定较短的私有临时目录，使完整端点路径不超过 107 字节。\n`}
源码仓库的 \`docs/guides/2026-12-24-首次部署与安装指南.md\` 介绍服务策略和自定义路径。
退出码与恢复流程见 \`docs/guides/2026-12-24-升级迁移与恢复指南.md\`。
`;
}

function noticeText(name) {
  const source = path.join(__dirname, "packaging", name);
  if (!fs.lstatSync(source, { throwIfNoEntry: false })?.isFile()) {
    fail(`missing or non-regular notice file: ${name}`);
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(source));
  if (!text.trim() || !text.endsWith("\n") || text.includes("~~~~")) {
    fail(`invalid notice file: ${name}`);
  }
  return text;
}

function dependenciesText(metadata, lockSha256, platform, { target, cross, crt, inspections } = {}) {
  const members = metadata.members.map((member) => `- \`${member}\``).join("\n");
  const notices = noticeText("THIRD-PARTY-NOTICES.txt");
  let runtime = noticeText("TOOLCHAIN-NOTICES.txt");
  const windowsGnu = target === WINDOWS_GNU;
  const externalWindows = platform === "windows" && target === null;
  const alternateWindows = externalWindows || windowsGnu || crt === "dynamic" || (platform === "windows" && cross);
  let windowsRuntime = `本机固定 NTFS 卷。由打包器原生构建的两个程序静态链接 Visual C++ 运行库
和通用 C 运行库（UCRT），无需另装这两项运行库。程序使用 Windows 系统 DLL。`;
  let importDetails = "";
  if (alternateWindows) {
    runtime = runtime.replace(/\r\n/g, "\n");
    const start = runtime.indexOf("\nWindows MSVC 目标\n");
    const end = runtime.indexOf("\n=== 288ceccbec5d ===", start);
    if (start < 0 || end <= start) fail("missing Windows MSVC section in toolchain notices");
    let replacement;
    if (windowsGnu) {
      windowsRuntime = "本机固定 NTFS 卷。此开发包由打包器交叉构建，使用 GNU/MinGW-w64 目标，运行前请核对下列 DLL。";
      replacement = noticeText("MINGW-NOTICES.txt");
    } else if (externalWindows) {
      windowsRuntime = "本机固定 NTFS 卷。两个程序从 --bin-dir 导入，构建工具链和链接方式由程序提供者说明。运行前请核对下列 DLL。";
      replacement = "Windows 外部程序\n请向程序提供者核对所用运行库及许可。\n";
    } else if (crt === "dynamic") {
      const origin = cross ? "使用 cargo-xwin 交叉构建" : "原生构建";
      windowsRuntime = `本机固定 NTFS 卷。此开发包由打包器${origin}，使用 MSVC 动态 CRT，运行前请核对下列 DLL。`;
      replacement = "Windows MSVC 动态 CRT 开发目标\n程序使用目标机器提供的 Windows 系统 DLL 和导入表所列的运行库。\n";
    } else {
      windowsRuntime = `本机固定 NTFS 卷。打包器使用 cargo-xwin 交叉构建两个程序，静态链接 Visual C++ 运行库
和通用 C 运行库（UCRT），无需另装这两项运行库。程序使用 Windows 系统 DLL。`;
      replacement = "Windows MSVC 静态 CRT 交叉开发目标\n两个程序包含 Microsoft 启动代码、静态 Visual C++ 运行库及 Windows SDK 的静态通用 C 运行库（UCRT）。\n程序使用 Windows 系统 DLL。安装包不另附 Microsoft 运行库 DLL 或开发工具。\n";
    }
    runtime = runtime.slice(0, start + 1) + replacement + runtime.slice(end);
    if (windowsGnu) {
      const source = "x86_64-pc-windows-msvc   Rust 1.100.0";
      if (!runtime.includes(source)) fail("missing Rust 1.100.0 source in toolchain notices");
      runtime = runtime.replace(source, "x86_64-pc-windows-gnu   Rust 1.100.0");
    }
    const dllList = (dlls) => [...new Set(dlls.map((dll) => dll.toLowerCase()))].sort().join(", ") || "无";
    importDetails = "\n\n## PE 导入表\n\n以下为打包时检查到的程序级 DLL 导入。安装包不附带这些 DLL。\n\n" +
      ["nexcab.exe", "nexcabd.exe"].map((name) => {
        const { directImports, delayedImports } = inspections[name];
        return `- ${name} 普通导入：${dllList(directImports)}\n  延迟导入：${dllList(delayedImports)}\n`;
      }).join("");
  }
  const linuxRuntime = target === LINUX_GNU ?
    "此开发包使用 Linux GNU 目标，系统库要求取决于实际链接结果。" :
    "Linux 可执行文件的系统库要求取决于实际构建目标及链接方式。首发 Linux x86_64\n分发包使用 musl 静态链接。";
  const runtimeIntro = externalWindows ?
    "以下标准库与原生运行库声明供参考。外部程序的组件和许可请向程序提供者核对。" :
    alternateWindows ? "本节列出此开发目标使用的标准库和原生运行库声明。" :
      "以下说明适用于按首发工具链核定的分发包。自行构建或使用外部程序打包时，\n请按实际目标、编译器和链接内容重新核对运行要求与许可。";
  const lockIntro = externalWindows ?
    `以下 Cargo 依赖说明以打包源码为准。生成本包时，打包源码的
\`Cargo.lock\` 的 SHA-256 为 \`${lockSha256}\`。` :
    `nexcab 与 nexcabd 由 Rust workspace 构建。构建依赖（含补丁 crate）以
\`Cargo.lock\` 为准，生成本包时其 SHA-256 为 \`${lockSha256}\`。`;
  return `# NexCab 依赖说明

${lockIntro}
${platform === "windows" ? `
Windows 安装使用 PowerShell（含 Expand-Archive），程序目录与 home 使用
${windowsRuntime}
注册服务另需系统 .NET Framework v4 的 csc.exe。` : `
${linuxRuntime}安装与卸载使用 Bash 和 \`flock\`。`}

两平台的安装、运行、离线升级和恢复均无需安装 Node.js、npm、Python 或 Rust 工具链。

workspace 成员（版本统一继承根 \`Cargo.toml\`）：

${members}${importDetails}

NexCab 的 MIT 许可证全文见包内 \`LICENSE\`。第三方依赖适用各自的许可证。

## 第三方声明与许可文本

~~~~text
${notices}~~~~

## 标准库与原生运行库声明

${runtimeIntro}

~~~~text
${runtime}~~~~
`;
}

// Build and verify the complete pair on the destination filesystem. A hard
// link publishes each file exclusively. The sidecar is the completion marker.
// No failure path truncates a previous archive or removes another run's file.
async function publish(archivePath, bytes, { platform, arch, channel }) {
  const dir = path.dirname(archivePath);
  const name = path.basename(archivePath);
  const digest = sha256(bytes);
  const sidecar = Buffer.from(`${digest}  ${name}\n`);
  const receipt = `${archivePath}.sha256`;
  fs.mkdirSync(dir, { recursive: true });
  const work = fs.mkdtempSync(path.join(dir, ".nexcab-output-"));
  const file = path.join(work, name);
  try {
    fs.writeFileSync(file, bytes, { flag: "wx" });
    fs.writeFileSync(`${file}.sha256`, sidecar, { flag: "wx" });
    await verifyPackage(file, { platform, arch, quiet: true });
    const existing = (location) => fs.lstatSync(location, { throwIfNoEntry: false });
    const prior = existing(archivePath);
    const priorReceipt = existing(receipt);
    if (prior || priorReceipt) {
      if (channel === "dev" && prior?.isFile() && priorReceipt?.isFile() &&
          fs.readFileSync(archivePath).equals(bytes) && fs.readFileSync(receipt).equals(sidecar)) {
        return digest;
      }
      fail(`output exists; choose a fresh --out or NEXCAB_DIST_DIR: ${archivePath}`);
    }
    fs.linkSync(file, archivePath);
    try {
      fs.linkSync(`${file}.sha256`, receipt);
    } catch (error) {
      const published = existing(archivePath);
      const staged = existing(file);
      if (published?.ino === staged.ino && published.dev === staged.dev) fs.unlinkSync(archivePath);
      throw error;
    }
    return digest;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

async function buildArchive(options) {
  if (!["linux", "windows"].includes(options.platform || "")) {
    fail("--platform must be linux or windows");
  }
  const platform = options.platform;
  const arch = options.arch || "x86_64";
  if (arch !== "x86_64") fail(`unsupported architecture: ${arch}`);
  if (options.skipBuild && !options.binDir) fail("--skip-build requires --bin-dir");
  if (options.version && !options.binDir) fail("--version overrides require development --bin-dir inputs");
  if (options.version && !VALID_VERSION.test(options.version)) fail("invalid version");
  const windows = platform === "windows";
  const defaultTarget = windows ? WINDOWS_TARGET : LINUX_MUSL;
  const target = options.target ?? defaultTarget;
  if (![defaultTarget, windows ? WINDOWS_GNU : LINUX_GNU].includes(target)) {
    fail(`unsupported target ${target} for ${platform}`);
  }
  if (options.crt !== undefined && (!["static", "dynamic"].includes(options.crt) ||
      target !== WINDOWS_TARGET || options.binDir)) {
    fail("--crt static|dynamic requires a Windows MSVC build");
  }
  if (windows && process.platform !== "win32" && !options.binDir && !options.target) {
    fail("for development Windows cross-builds, explicitly select the windows-gnu or windows-xwin service");
  }
  if (target === WINDOWS_GNU && process.platform === "win32") fail("Windows GNU packaging requires a cross-build");
  const { channel: requestedChannel } = getSource();
  const controlled = requestedChannel !== "dev";
  if (controlled && (options.binDir || target !== defaultTarget || options.crt === "dynamic" ||
      process.platform !== (windows ? "win32" : "linux"))) {
    fail("candidate and release packages require native Linux musl or Windows MSVC with static CRT");
  }
  if (controlled && options.upgrade !== null) fail("--upgrade is permitted only for dev fixtures");
  const fixture = loadUpgradeDescriptor(options.upgrade);
  const lockPath = path.join(REPO_ROOT, "Cargo.lock");
  const lockSha256 = fileSha256(lockPath);
  const inputs = options.binDir ? null : inputDigest(controlled);
  const result = options.binDir ? await prebuilt(options) :
    await build({ target, package: true, offline: options.offline, crt: options.crt });
  const { channel, git, metadata, buildArgs, versions, toolchain, cross, crt } = result;
  if (result.platform !== platform || channel !== requestedChannel ||
      (!options.binDir && (result.target !== target || crt !== (target === WINDOWS_TARGET ? options.crt ?? "static" : null))) ||
      (target === WINDOWS_GNU && !cross) || (controlled && cross)) {
    fail("unexpected build target, CRT, or channel");
  }
  const version = options.version || metadata.version;
  if (!VALID_VERSION.test(version)) fail("invalid version");
  const upgrade = fixture ?? releaseUpgrade(channel, version);
  const directory = crt === "dynamic" ? `${target}-dynamic` : result.target || `prebuilt-${platform}`;
  const outDir = path.resolve(options.out || path.join(process.env.NEXCAB_DIST_DIR || path.join(REPO_ROOT, "dist"), channel, directory));

  const staging = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-package-"));
  const cleanup = () => {
    try {
      fs.rmSync(staging, { recursive: true, force: true });
    } catch {
      // Best effort only.
    }
  };
  try {
    fs.mkdirSync(path.join(staging, "bin"), { recursive: true });
    const inspections = stageBinaries(staging, result);
    if (fileSha256(lockPath) !== lockSha256) fail("Cargo.lock changed during the build");
    const manifest = {
      product: "nexcab",
      version,
      channel,
      platform,
      arch,
      source: {
        git,
        toolchain,
        lock_sha256: lockSha256,
        inputs_sha256: inputs,
        build: {
          args: buildArgs, binary_source: options.binDir ? "bin-dir" : "build", target: result.target, cross,
          ...(crt === "dynamic" && { crt }),
        },
        binaries: versions,
      },
      license: {
        file: "LICENSE",
        spdx: "MIT",
      },
      // manifest.json is covered by SHA256SUMS but cannot carry its own
      // digest (writing the digest would change the bytes).
      files: [],
    };
    fs.writeFileSync(
      path.join(staging, "README.md"),
      readmeText(version, channel, platform, arch),
    );
    fs.writeFileSync(
      path.join(staging, "DEPENDENCIES.md"),
      dependenciesText(metadata, lockSha256, platform, { target: result.target, cross, crt, inspections }),
    );
    if (upgrade) manifest.upgrade = upgrade;
    manifest.files = packagedFileList(platform, staging);
    fs.writeFileSync(
      path.join(staging, "manifest.json"),
      `${JSON.stringify(manifest, null, 2)}\n`,
    );

    const entries = collectStagedEntries(staging, manifest.files, platform === "linux");
    // SHA256SUMS covers every packaged file including manifest.json.
    const sumLines = entries
      .filter((entry) => entry.type === "file" && path.posix.basename(entry.name) !== "SHA256SUMS")
      .map((entry) => `${sha256(entry.data)}  ${entry.name}`)
      .sort();
    entries.push({
      name: "SHA256SUMS",
      type: "file",
      mode: 0o644,
      data: Buffer.from(`${sumLines.join("\n")}\n`),
    });

    const baseName = `nexcab-${version}-${platform}-${arch}`;
    const archivePath = path.join(outDir, `${baseName}${platform === "linux" ? ".tar.gz" : ".zip"}`);
    const archive = platform === "linux" ? await writeTarGz(entries) : await writeZip(entries);
    if (!options.binDir && inputs !== inputDigest(controlled)) fail("package source files changed during the build");
    const digest = await publish(archivePath, archive, { platform, arch, channel });
    console.log(`packaged ${archivePath}`);
    console.log(`sha256 ${digest}`);
  } finally {
    cleanup();
  }
}

function collectStagedEntries(staging, manifestFiles, includeDirectories) {
  const modes = new Map(manifestFiles.map((file) => [file.path, parseInt(file.mode, 8)]));
  const entries = [];
  const walk = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (includeDirectories) entries.push({ name: `${relative}/`, type: "directory", mode: 0o755 });
        walk(full, relative);
      } else if (entry.isFile()) {
        entries.push({
          name: relative,
          type: "file",
          mode: modes.get(relative) ?? 0o644,
          data: fs.readFileSync(full),
        });
      } else {
        fail(`refusing to package a non-regular file: ${full}`);
      }
    }
  };
  walk(staging, "");
  return entries;
}

// --- Package verification --------------------------------------------------

async function verifyPackage(archivePath, expected) {
  if (!fs.existsSync(archivePath)) fail(`archive not found: ${archivePath}`);
  const summaryPath = `${archivePath}.sha256`;
  if (!fs.existsSync(summaryPath)) {
    fail(`external digest file missing: ${summaryPath}`);
  }
  const summary = fs.readFileSync(summaryPath, "utf8").trim();
  const [expectedDigest, ...rest] = summary.split(/\s+/);
  const listedName = rest.join(" ");
  if (listedName && listedName !== path.basename(archivePath)) {
    fail(`external digest names a different file: ${listedName}`);
  }
  const archive = fs.readFileSync(archivePath);
  const actualDigest = sha256(archive);
  if (actualDigest !== expectedDigest) {
    fail(`external SHA-256 mismatch: expected ${expectedDigest}, got ${actualDigest}`);
  }

  const isZip = archivePath.endsWith(".zip");
  const isTar = archivePath.endsWith(".tar.gz") || archivePath.endsWith(".tgz");
  if (!isZip && !isTar) fail(`unsupported archive format: ${archivePath}`);

  let entries;
  try {
    entries = isTar ? await readTarGz(archive, { distribution: true }) : await readZip(archive);
  } catch (error) {
    fail(`cannot read archive ${archivePath}: ${error.message}`);
  }

  const files = new Map();
  const directories = new Set();
  for (const entry of entries) {
    if (entry.type === "symlink") fail(`archive contains a symlink: ${entry.name}`);
    const directory = entry.type === "directory";
    const name = directory && entry.name.endsWith("/") ? entry.name.slice(0, -1) : entry.name;
    if (!isSafePackageRelative(name)) fail(`archive contains an unsafe path: ${entry.name}`);
    if (directory) {
      if (directories.has(name)) fail(`archive contains a duplicate directory entry: ${entry.name}`);
      directories.add(name);
    } else {
      if (entry.type !== "file") fail(`archive contains an unsupported entry type: ${entry.name}`);
      if (files.has(name)) fail(`archive contains a duplicate entry: ${entry.name}`);
      files.set(name, entry);
    }
  }

  // Apply the same case, alias and directory rules as the Windows installer.
  if (isZip) {
    try {
      validateZipEntries(entries);
    } catch (error) {
      fail(error.message);
    }
  }

  // Account for implicit directories as well. A file may not also be a directory.
  const parents = new Set();
  for (const name of files.keys()) {
    for (let parent = path.posix.dirname(name); parent !== "."; parent = path.posix.dirname(parent)) {
      parents.add(parent);
      if (files.has(parent)) fail(`archive contains a file used as a directory: ${parent}`);
    }
  }
  for (const directory of directories) {
    if (!parents.has(directory)) fail(`archive contains an unexpected directory entry: ${directory}/`);
  }

  // Verify the original entry bytes and permission bits without extraction.
  const manifestEntry = files.get("manifest.json");
  if (!manifestEntry) fail("archive is missing manifest.json");
  const manifest = parseStrictJson(manifestEntry.data);
  if (manifest.platform !== (isZip ? "windows" : "linux") || manifest.arch !== "x86_64") {
    fail("manifest platform or architecture disagrees with the package format");
  }
  if (expected.platform && manifest.platform !== expected.platform) {
    fail(`archive platform ${manifest.platform} does not match expected ${expected.platform}`);
  }
  if (expected.arch && manifest.arch !== expected.arch) {
    fail(`archive arch ${manifest.arch} does not match expected ${expected.arch}`);
  }
  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    fail("manifest.json does not list packaged files");
  }
  const listed = new Set();
  for (const entry of manifest.files) {
    if (!isSafePackageRelative(entry.path)) fail(`manifest lists an unsafe path: ${entry.path}`);
    if (listed.has(entry.path)) fail(`manifest lists a duplicate path: ${entry.path}`);
    listed.add(entry.path);
    const file = files.get(entry.path);
    if (!file) fail(`manifest file missing from archive: ${entry.path}`);
    if (file.data.length !== entry.size) {
      fail(`manifest size mismatch for ${entry.path}: ${file.data.length} != ${entry.size}`);
    }
    if (sha256(file.data) !== entry.sha256) {
      fail(`manifest digest mismatch for ${entry.path}`);
    }
    if (file.mode.toString(8).padStart(4, "0") !== entry.mode) {
      fail(`manifest mode mismatch for ${entry.path}: archive ${file.mode.toString(8)} != ${entry.mode}`);
    }
  }
  for (const name of files.keys()) {
    if (listed.has(name) || name === "SHA256SUMS" || name === "manifest.json") continue;
    fail(`archive contains a file that is not in the manifest: ${name}`);
  }
  const sums = [...files.values()].filter((entry) => entry.name !== "SHA256SUMS")
    .map((entry) => `${sha256(entry.data)}  ${entry.name}\n`).sort().join("");
  if (!files.get("SHA256SUMS")?.data.equals(Buffer.from(sums))) fail("archive SHA256SUMS mismatch");
  if (expected.quiet) return manifest;
  console.log(`verified ${archivePath}`);
  console.log(`  version ${manifest.version}, platform ${manifest.platform}, arch ${manifest.arch}`);
  console.log(`  ${manifest.files.length} manifest files verified`);
  return manifest;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.verify) {
    await verifyPackage(path.resolve(options.verify), {
      platform: options.platform,
      arch: options.arch,
    });
    return;
  }
  await buildArchive(options);
}

// The offline checker renders the canonical document from trusted source
// inputs. Importing this module must never build or extract a package.
module.exports = { inputDigest, publish, dependenciesText, windowsBuildEnvironment, checkWindowsRuntime };

if (require.main === module) {
  main().catch((error) => {
    console.error(`package.js: error: ${error.message}`);
    process.exitCode = 1;
  });
}
