#!/usr/bin/env node
// Offline package builder and verifier for NexCab distribution archives.
//
// Builds one archive per platform from a whitelist of packaged files:
//   node scripts/build/package.js --platform linux|windows [--arch x86_64]
//        [--out <dir>] [--bin-dir <dir>] [--skip-build] [--version <x.y.z>] [--upgrade <descriptor.json>]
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

const REPO_ROOT = path.resolve(__dirname, "../..");
const VALID_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]*$/;
const WINDOWS_TARGET = "x86_64-pc-windows-msvc";

class PackageError extends Error {}

function fail(message) {
  throw new PackageError(message);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd || REPO_ROOT,
    encoding: "utf8",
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

function gitOutput(...args) {
  // Soft fallback: a missing or failing git yields null, never a hard error.
  const result = spawnSync("git", args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) return null;
  return (result.stdout || "").trim();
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
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const needValue = () => {
      index += 1;
      if (index >= argv.length) fail(`option ${argument} requires a value`);
      return argv[index];
    };
    switch (argument) {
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
            "[--out <dir>] [--bin-dir <dir>] [--skip-build] [--version <x.y.z>] [--upgrade <descriptor.json>]\n" +
            "       node scripts/build/package.js --verify <archive> [--platform <platform>] [--arch <arch>]",
        );
        process.exit(0);
        break;
      default:
        fail(`unknown argument: ${argument}`);
    }
  }
  return options;
}

function workspaceMetadata() {
  const raw = run("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"]);
  const metadata = JSON.parse(raw);
  // Virtual workspaces report the metadata schema version at the top level;
  // the product version comes from [workspace.package] in the root manifest.
  const manifestText = fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const section = /(?:^|\n)\[workspace\.package\]\n([\s\S]*?)(?:\n\[|\n#|\z)/.exec(manifestText);
  const version = section ? /^\s*version\s*=\s*"([^"]+)"/m.exec(section[1]) : null;
  if (!version) {
    fail("could not read [workspace.package] version from the root Cargo.toml");
  }
  return {
    version: version[1],
    members: metadata.packages
      .filter((pkg) => metadata.workspace_members.includes(pkg.id))
      .map((pkg) => pkg.name)
      .sort(),
  };
}

function channelInfo(explicitVersion) {
  const channel = process.env.NEXCAB_RELEASE_CHANNEL || "dev";
  if (!["dev", "candidate", "release"].includes(channel)) {
    fail(`unsupported release channel: ${channel}`);
  }
  const head = gitOutput("rev-parse", "--verify", "HEAD") || "unknown";
  const tree = gitOutput("rev-parse", "--verify", "HEAD^{tree}") || "unknown";
  const status = gitOutput("status", "--porcelain", "--untracked-files=normal");
  const dirty = status !== null ? status.length > 0 : null;
  if (channel !== "dev" && dirty !== false) {
    fail(
      `release channel '${channel}' requires a clean source tree; ` +
        (dirty === null ? "git status is unavailable" : "the working tree has uncommitted changes"),
    );
  }
  return { channel, head, tree, dirty };
}

function windowsBuildEnvironment(env) {
  const flags = env.CARGO_ENCODED_RUSTFLAGS ??
    (env.RUSTFLAGS ?? env.CARGO_BUILD_RUSTFLAGS ?? "").split(/\s+/).filter(Boolean).join("\x1f");
  // Cargo exposes crt-static to native build scripts through CARGO_CFG_TARGET_FEATURE.
  return {
    ...env,
    CARGO_ENCODED_RUSTFLAGS: [flags, "-C", "target-feature=+crt-static"].filter(Boolean).join("\x1f"),
  };
}

function checkWindowsRuntime(binary, output) {
  const imports = /(?:^|\n)[ \t]*Image has the following dependencies:\r?\n([\s\S]*?)\r?\n[ \t]*Summary[ \t]*(?:\r?\n|$)/.exec(output);
  const dlls = imports?.[1].split(/\r?\n/).map((line) => line.trim()).filter(
    (line) => line && line !== "Image has the following delay load dependencies:",
  );
  if (!/^[ \t]*File Type: EXECUTABLE IMAGE[ \t]*\r?$/m.test(output) ||
      !dlls?.length || !dlls.every((dll) => /^[A-Za-z0-9_.-]+\.dll$/i.test(dll))) {
    fail(`could not read DLL dependencies from dumpbin for ${binary}`);
  }
  const runtime = dlls.filter((dll) => /^(?:api-ms-win-crt-|ext-ms-win-crt-|ucrtbase|vcruntime|msvc[prm]|concrt|vcomp|vccorlib)/i.test(dll));
  if (runtime.length) fail(`${binary} imports dynamic C runtime DLLs: ${runtime.join(", ")}`);
}

function locateBinaries(options, platform) {
  const suffix = platform === "windows" ? ".exe" : "";
  const names = { nexcab: `nexcab${suffix}`, nexcabd: `nexcabd${suffix}` };
  let binaries;
  let buildArgs;
  if (options.binDir) {
    if (!fs.existsSync(options.binDir)) fail(`--bin-dir does not exist: ${options.binDir}`);
    binaries = {};
    for (const [key, name] of Object.entries(names)) {
      const candidate = path.join(options.binDir, name);
      if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
        fail(`--bin-dir is missing ${name}: ${options.binDir}`);
      }
      binaries[key] = candidate;
    }
    buildArgs = `prebuilt binaries from --bin-dir ${options.binDir}`;
  } else {
    if (options.skipBuild) fail("--skip-build requires --bin-dir");
    const cargoArgs = ["build", "--locked", "--release", "--bins"];
    let targetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
    let env = process.env;
    if (platform === "windows") {
      if (process.platform !== "win32" ||
          !run("rustc", ["-vV"]).split(/\r?\n/).includes(`host: ${WINDOWS_TARGET}`)) {
        fail(`Windows packaging requires a native ${WINDOWS_TARGET} toolchain`);
      }
      // An explicit target keeps the target CRT flags out of host build scripts and proc macros.
      cargoArgs.push("--target", WINDOWS_TARGET);
      targetDir = path.join(targetDir, WINDOWS_TARGET);
      env = windowsBuildEnvironment(env);
    }
    run("cargo", cargoArgs, { env });
    buildArgs = `cargo ${cargoArgs.join(" ")}`;
    binaries = {};
    for (const [key, name] of Object.entries(names)) {
      const candidate = path.join(targetDir, "release", name);
      if (!fs.existsSync(candidate)) fail(`built binary not found: ${candidate}`);
      binaries[key] = candidate;
    }
  }
  const versions = {};
  for (const [key, binary] of Object.entries(binaries)) {
    // Record the actual --version output so dev builds state their real value.
    const result = spawnSync(binary, ["--version"], { encoding: "utf8" });
    versions[key] = result.status === 0 ? (result.stdout || "").trim() : `unavailable (exit ${result.status})`;
  }
  return { binaries, versions, buildArgs };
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
    push(name, path.join(REPO_ROOT, "packaging", "linux", name), 0o755);
  const windowsScript = (name) =>
    push(name, path.join(REPO_ROOT, "packaging", "windows", name), 0o755);
  if (platform === "linux") {
    for (const name of ["common.sh", "install.sh", "uninstall.sh", "nexcab-service.sh", "diagnose.sh"]) {
      linuxScript(name);
    }
  } else {
    for (const name of ["install.ps1", "uninstall.ps1", "nexcab-service.ps1", "diagnose.ps1", "common.ps1"]) {
      windowsScript(name);
    }
    push("NexCabService.cs", path.join(REPO_ROOT, "packaging", "windows", "NexCabService.cs"), 0o644);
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

构建渠道为 ${channel}。bin/ 内含配套的 nexcab 命令行程序与 nexcabd 守护进程；
另附安装、卸载、服务控制和诊断脚本。依赖与许可证见 DEPENDENCIES.md。

## 安装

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
程序与 home 默认分别位于 \`%LOCALAPPDATA%\\Programs\\nexcab\` 和
\`%LOCALAPPDATA%\\nexcab\\home\`。可用 \`-Prefix\`、\`-HomeDir\` 选择位置。` : `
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
进程按 Ctrl+C。${windows ? `Windows 前台进程须附加到控制台。` : `Linux 两个终端须使用相同且非空的 \`XDG_RUNTIME_DIR\`，其下 \`nexcab/admin.sock\` 的完整路径最多 107 字节。`}
${windows ? `
\`\`\`powershell
& "$env:LOCALAPPDATA\\Programs\\nexcab\\bin\\nexcabd.exe" --home "$env:LOCALAPPDATA\\nexcab\\home"
& "$env:LOCALAPPDATA\\Programs\\nexcab\\bin\\nexcab.exe" status
& "$env:LOCALAPPDATA\\Programs\\nexcab\\service\\diagnose.ps1"
\`\`\`

注册服务后可调用安装目录 \`service\\nexcab-service.ps1\` 的 \`start\`、\`stop\`、
\`status\`。停止前台进程后，可在可信解包目录运行 \`& .\\uninstall.ps1\`；
已注册服务时须用管理员会话。` : `
\`\`\`sh
"$HOME/.local/lib/nexcab/bin/nexcabd"
"$HOME/.local/lib/nexcab/bin/nexcab" status
"$HOME/.local/lib/nexcab/service/diagnose.sh"
\`\`\`

使用自定义 home 时，在前台和 CLI 终端都将 \`NEXCAB_HOME\` 设为安装时的目录，
让守护进程和本地别名使用同一目录。诊断脚本按安装记录显示 home。
使用 systemd 用户服务时，可调用安装目录 \`service/nexcab-service.sh\` 的
\`start\`、\`stop\`、\`status\`。停止前台进程后，可在可信解包目录运行
\`./uninstall.sh\`；仅程序安装用 \`./uninstall.sh --no-service\`。`}
守护进程日志在 \`<home>/logs/nexcabd.log\`，轮转副本位于同一目录。
卸载保留 home。${windows ? "使用自定义程序或数据目录时，卸载需传相同路径。" : "自定义前缀须用 \`--prefix\` 传入原值。卸载按安装记录定位 home，若传 \`--home\` 须与记录一致。"}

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
${windows ? "" : `Linux 无服务升级和隔离恢复使用临时管理端点。执行前可用 \`TMPDIR\` 指定较短的私有临时目录，使完整端点路径不超过 107 字节。\n`}首发没有受支持的正式前版。原型数据目录须保持隔离，首发包不支持原地升级或接管。
首发支持 Linux 和 Windows 的 x86_64 分发包。
服务策略、自定义路径、退出码与恢复流程见源码仓库 docs/deployment/ 下的
首次部署与安装指南、升级迁移与恢复指南。
`;
}

function noticeText(name) {
  const source = path.join(REPO_ROOT, "packaging", name);
  if (!fs.lstatSync(source, { throwIfNoEntry: false })?.isFile()) {
    fail(`missing or non-regular notice file: ${name}`);
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(source));
  if (!text.trim() || !text.endsWith("\n") || text.includes("~~~~")) {
    fail(`invalid notice file: ${name}`);
  }
  return text;
}

function dependenciesText(metadata, lockSha256, platform) {
  const members = metadata.members.map((member) => `- \`${member}\``).join("\n");
  const notices = noticeText("THIRD-PARTY-NOTICES.txt");
  const runtime = noticeText("TOOLCHAIN-NOTICES.txt");
  return `# NexCab 依赖说明

nexcab 与 nexcabd 由 Rust workspace 构建。构建依赖（含补丁 crate）以
\`Cargo.lock\` 为准，生成本包时其 SHA-256 为 \`${lockSha256}\`。
${platform === "windows" ? `
Windows 安装使用 PowerShell（含 Expand-Archive），程序目录与 home 使用
本机固定 NTFS 卷。由打包器原生构建的两个程序静态链接 Visual C++ 运行库
和通用 C 运行库（UCRT），无需另装这两项运行库。程序使用 Windows 系统 DLL。
注册服务另需系统 .NET Framework v4 的 csc.exe。` : `
Linux 可执行文件的系统库要求取决于实际构建目标及链接方式。首发 Linux x86_64
分发包使用 musl 静态链接。安装与卸载使用 Bash 和 \`flock\`。`}

两平台的安装、运行、离线升级和恢复均无需安装 Node.js、npm、Python 或 Rust 工具链。

workspace 成员（版本统一继承根 \`Cargo.toml\`）：

${members}

NexCab 的 MIT 许可证全文见包内 \`LICENSE\`。第三方依赖适用各自的许可证。

## 第三方声明与许可文本

~~~~text
${notices}~~~~

## 标准库与原生运行库声明

以下说明适用于按首发工具链核定的分发包。自行构建或使用外部程序打包时，
请按实际目标、编译器和链接内容重新核对运行要求与许可。

~~~~text
${runtime}~~~~
`;
}

async function buildArchive(options) {
  if (!["linux", "windows"].includes(options.platform || "")) {
    fail("--platform must be linux or windows");
  }
  const platform = options.platform;
  const arch = options.arch || "x86_64";
  if (!/^[A-Za-z0-9_-]+$/.test(arch)) fail(`invalid architecture: ${arch}`);
  if (platform === "windows" && arch !== "x86_64") {
    fail("Windows offline upgrade requires an x86_64 package");
  }
  const outDir = path.resolve(options.out || path.join(REPO_ROOT, "dist"));
  const metadata = workspaceMetadata();
  const version = options.version || metadata.version;
  if (!VALID_VERSION.test(version)) fail(`invalid version: ${version}`);
  // Optional successor-upgrade declaration; null for a default build.
  const upgrade = loadUpgradeDescriptor(options.upgrade);
  const channel = channelInfo();
  const windowsBuild = platform === "windows" && !options.binDir;
  if (platform === "windows" && options.binDir && channel.channel !== "dev") {
    fail("Windows candidate and release packages require a native build");
  }
  const { binaries, versions, buildArgs } = locateBinaries(options, platform);
  const lockPath = path.join(REPO_ROOT, "Cargo.lock");
  const lockSha256 = fileSha256(lockPath);
  const rustc = run("rustc", ["--version"]).trim();
  const cargo = run("cargo", ["--version"]).trim();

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
    const suffix = platform === "windows" ? ".exe" : "";
    for (const [key, name] of Object.entries({ nexcab: `nexcab${suffix}`, nexcabd: `nexcabd${suffix}` })) {
      const staged = path.join(staging, "bin", name);
      fs.copyFileSync(binaries[key], staged);
      fs.chmodSync(staged, 0o755);
      if (windowsBuild) {
        const output = run("dumpbin.exe", ["/nologo", "/dependents", staged], {
          env: { ...process.env, VSLANG: "1033" },
        });
        checkWindowsRuntime(name, output);
      }
    }
    const manifest = {
      product: "nexcab",
      version,
      channel: channel.channel,
      platform,
      arch,
      source: {
        git: { head: channel.head, tree: channel.tree, dirty: channel.dirty },
        toolchain: { rustc, cargo },
        lock_sha256: lockSha256,
        build: { args: buildArgs, binary_source: options.binDir ? "bin-dir" : "build" },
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
      readmeText(version, channel.channel, platform, arch),
    );
    fs.writeFileSync(
      path.join(staging, "DEPENDENCIES.md"),
      dependenciesText(metadata, lockSha256, platform),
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
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(archivePath, archive);
    const digest = fileSha256(archivePath);
    fs.writeFileSync(path.join(outDir, `${path.basename(archivePath)}.sha256`), `${digest}  ${path.basename(archivePath)}\n`);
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
  const manifest = JSON.parse(manifestEntry.data.toString("utf8"));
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
module.exports = { dependenciesText, windowsBuildEnvironment, checkWindowsRuntime };

if (require.main === module) {
  main().catch((error) => {
    if (!(error instanceof PackageError)) throw error;
    console.error(`package.js: error: ${error.message}`);
    process.exitCode = 1;
  });
}
