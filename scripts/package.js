#!/usr/bin/env node
// Offline package builder and verifier for NexCab distribution archives.
//
// Builds one archive per platform from a whitelist of packaged files:
//   node scripts/package.js --platform linux|windows [--arch x86_64]
//        [--out <dir>] [--bin-dir <dir>] [--skip-build] [--version <x.y.z>]
//   node scripts/package.js --verify <archive> [--platform linux|windows]
//        [--arch x86_64]
//
// Only Node.js built-in modules are used; python3 is spawned for the Windows
// zip container. No npm dependencies are added.
"use strict";

const { execFileSync, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");

const REPO_ROOT = path.resolve(__dirname, "..");
const FIXED_MTIME = 1735689600; // 2025-01-01T00:00:00Z; deterministic archives.
const VALID_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]*$/;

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
    windowsUpgradeArchives: null,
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
      case "--windows-upgrade-archives":
        options.windowsUpgradeArchives = needValue();
        break;
      case "--upgrade":
        // Optional successor-upgrade declaration (JSON descriptor). Adds an
        // "upgrade" section to the manifest and stages the descriptor's extra
        // files (migration driver / config transform) into the package. A
        // production build that does not pass this flag is unaffected, so
        // test-only fixtures never enter a default package.
        options.upgrade = needValue();
        break;
      case "--help":
      case "-h":
        console.log(
          "Usage: node scripts/package.js --platform linux|windows [--arch <arch>] " +
            "[--out <dir>] [--bin-dir <dir>] [--skip-build] [--version <x.y.z>] [--windows-upgrade-archives <dir>]\n" +
            "       node scripts/package.js --verify <archive> [--platform <platform>] [--arch <arch>]",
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

function locateBinaries(options, platform, arch) {
  const suffix = platform === "windows" ? ".exe" : "";
  const names = { nexcab: `nexcab${suffix}`, nexcabd: `nexcabd${suffix}` };
  let binaries;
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
  } else {
    if (options.skipBuild) fail("--skip-build requires --bin-dir");
    const targetDir =
      process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
    run("cargo", ["build", "--locked", "--release", "--bins"]);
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
  return { binaries, versions };
}

// Validate a package-relative destination path (no absolute paths, no "..",
// no empty/"."/leading-or-trailing slashes, no backslashes).
function isSafePackageRelative(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    !value.startsWith("/") &&
    !value.endsWith("/") &&
    !value.includes("\\") &&
    value.split("/").every((part) => part.length > 0 && part !== "." && part !== "..")
  );
}

// Load an optional successor-upgrade descriptor (JSON file). Shape:
//   { "upgrade": { ...manifest.upgrade... },
//     "files": [ { "src": "<repo-relative>", "dest": "<package-relative>", "mode": "0755" } ] }
// "src" is resolved inside the repository (escapes are refused); "dest" must be
// a safe package-relative path; "mode" is an octal value. Returns null when no
// descriptor is requested, so a default production build is unaffected.
function loadUpgradeDescriptor(descriptorPath) {
  if (!descriptorPath) return null;
  if (!fs.existsSync(descriptorPath) || fs.lstatSync(descriptorPath).isSymbolicLink()) {
    fail(`upgrade descriptor not found or unsafe: ${descriptorPath}`);
  }
  let descriptor;
  try {
    descriptor = JSON.parse(fs.readFileSync(descriptorPath, "utf8"));
  } catch (error) {
    fail(`upgrade descriptor is not valid JSON: ${error.message}`);
  }
  if (!descriptor || typeof descriptor !== "object" || !descriptor.upgrade || typeof descriptor.upgrade !== "object") {
    fail("upgrade descriptor must carry an 'upgrade' object");
  }
  const files = descriptor.files || [];
  if (!Array.isArray(files)) fail("upgrade descriptor 'files' must be an array");
  const normalized = [];
  for (const entry of files) {
    if (!entry || typeof entry !== "object") fail("upgrade descriptor file entry must be an object");
    const { src, dest, mode } = entry;
    if (typeof src !== "string" || typeof dest !== "string") {
      fail("upgrade descriptor file entry needs string src and dest");
    }
    const srcAbs = path.resolve(REPO_ROOT, src);
    if (srcAbs !== REPO_ROOT && !srcAbs.startsWith(REPO_ROOT + path.sep)) {
      fail(`upgrade descriptor src escapes the repository: ${src}`);
    }
    if (!fs.existsSync(srcAbs) || fs.lstatSync(srcAbs).isSymbolicLink()) {
      fail(`upgrade descriptor src missing or unsafe: ${src}`);
    }
    if (!isSafePackageRelative(dest)) {
      fail(`upgrade descriptor dest is not a safe package path: ${dest}`);
    }
    const modeNum = typeof mode === "string" ? parseInt(mode, 8) : Number(mode);
    if (!Number.isInteger(modeNum) || modeNum < 0 || modeNum > 0o7777) {
      fail(`upgrade descriptor file mode is invalid: ${entry.mode}`);
    }
    normalized.push({ src: srcAbs, dest, mode: modeNum });
  }
  return { upgrade: descriptor.upgrade, files: normalized };
}

function packagedFileList(platform, staging, manifest, upgradeDescriptor, windowsUpgradeArchives) {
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
    for (const name of ["common.sh", "install.sh", "uninstall.sh", "nexcab-service.sh", "diagnose.sh", "upgrade.sh"]) {
      linuxScript(name);
    }
  } else {
    for (const name of ["install.ps1", "uninstall.ps1", "nexcab-service.ps1", "diagnose.ps1", "common.ps1"]) {
      windowsScript(name);
    }
    push("NexCabService.cs", path.join(REPO_ROOT, "packaging", "windows", "NexCabService.cs"), 0o644);
  }
  if (platform === "windows" && windowsUpgradeArchives) {
    if (manifest.arch !== "x86_64") fail("Windows offline upgrade requires an x86_64 package");
    windowsScript("upgrade.ps1");
    for (const name of ["upgrade_windows.js", "upgrade_windows.py"]) {
      push(`upgrade/${name}`, path.join(REPO_ROOT, "scripts", name), 0o644);
    }
    const dependencies = path.join(REPO_ROOT, "packaging", "windows", "upgrade-dependencies");
    const destination = path.join(staging, "upgrade", "node_modules");
    run("python3", [path.join(dependencies, "prepare.py"), path.resolve(windowsUpgradeArchives), destination]);
    const lockPath = path.join(dependencies, "lock.json");
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    for (const [packageName, entry] of Object.entries(lock)) {
      for (const file of entry.files) record(`upgrade/node_modules/${packageName}/${file}`, 0o644);
    }
    push("upgrade/dependencies.json", lockPath, 0o644);
  }
  if (platform === "linux" || windowsUpgradeArchives) {
    // The offline upgrade engine ships in-package (upgrade/upgrade.sh runs
    // it); it is self-contained Node + python3 stdlib and never reads the
    // source repository. upgrade_ops.js orchestrates the sibling
    // upgrade_*.js domain modules shipped beside it.
    for (const name of [
      "upgrade.js",
      "upgrade_ops.js",
      "upgrade_common.js",
      "upgrade_lock.js",
      "upgrade_service.js",
      "upgrade_evidence.js",
      "upgrade_backup.js",
      "upgrade_stage.js",
      "upgrade_switch.js",
      "upgrade_restore.js",
    ]) {
      push(`upgrade/${name}`, path.join(REPO_ROOT, "scripts", name), 0o644);
    }
  }
  push("LICENSE", path.join(REPO_ROOT, "LICENSE"), 0o644);
  push("README.md", path.join(staging, "README.md"), 0o644);
  push("DEPENDENCIES.md", path.join(staging, "DEPENDENCIES.md"), 0o644);
  // The binaries were copied into staging by the caller.
  const suffix = platform === "windows" ? ".exe" : "";
  record(`bin/nexcab${suffix}`, 0o755);
  record(`bin/nexcabd${suffix}`, 0o755);
  // Optional successor-upgrade extra files (migration driver / config
  // transform) declared by the descriptor. Only present when --upgrade is used.
  if (upgradeDescriptor) {
    for (const entry of upgradeDescriptor.files) {
      push(entry.dest, entry.src, entry.mode);
    }
  }
  return files;
}

function readmeText(version, channel, platform, arch) {
  const name = `nexcab-${version}-${platform}-${arch}`;
  const windows = platform === "windows";
  return `# NexCab ${version} 离线安装包（${platform}/${arch}）

构建渠道为 ${channel}。bin/ 内含配套的 nexcab 命令行程序与 nexcabd 守护进程；
另附安装、卸载、服务控制、诊断和升级脚本。依赖与许可证见 DEPENDENCIES.md。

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
\`%LOCALAPPDATA%\\nexcab\\home\`。可用 \`-Prefix\`、\`-Home\` 选择位置。` : `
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

默认 prefix 为 \`$HOME/.local\`，程序位于 \`<prefix>/lib/nexcab\`，NexCab home
为 \`<prefix>/share/nexcab\`。可用 \`--prefix\`、\`--home\` 选择位置。安装与卸载
需要 \`flock\`。需要 systemd 用户服务时省略 \`--no-service\`；可加 \`--start\`
启用并启动本工具管理的单元。`}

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
"$HOME/.local/lib/nexcab/bin/nexcabd" --home "$HOME/.local/share/nexcab"
"$HOME/.local/lib/nexcab/bin/nexcab" status
"$HOME/.local/lib/nexcab/service/diagnose.sh"
\`\`\`

使用 systemd 用户服务时，可调用安装目录 \`service/nexcab-service.sh\` 的
\`start\`、\`stop\`、\`status\`。停止前台进程后，可在可信解包目录运行
\`./uninstall.sh\`；仅程序安装用 \`./uninstall.sh --no-service\`。`}
守护进程日志在 \`<home>/logs/nexcabd.log\`，轮转副本位于同一目录。
卸载保留 home。使用自定义程序或数据目录时，卸载需传相同路径。

## 显式升级与隔离恢复

先验证目标版本的归档摘要，再在受信的目标版本解包目录调用其升级入口。
下面的升级示例用于已停止的纯程序实例，使用该目标包对应的 archive 与 expected 值。
${windows ? `
\`\`\`powershell
& .\\upgrade.ps1 --archive "..\\$archive" --expected-sha256 $expected --no-service
& .\\upgrade.ps1 --status
\`\`\`
` : `
\`\`\`sh
./upgrade.sh --archive "../$archive" --expected-sha256 "$expected" --no-service
./upgrade.sh --status
\`\`\`
`}
\`--recover\` 只按现场证据处理受支持的中断状态，无法安全续作时转人工；
升级不会自动回滚。备份恢复使用 \`--restore-backup\`，必须同时指定两个全新、
互不重叠且与现有安装隔离的 \`--restore-prefix\` 和 \`--restore-home\`。
${windows ? "" : `Linux 无服务升级和隔离恢复使用临时管理端点。执行前可用 \`TMPDIR\` 指定较短的私有临时目录，使完整端点路径不超过 107 字节。\n`}首发没有受支持的正式前版。原型数据目录须保持隔离，首发包不支持原地升级或接管。
首发支持 Linux 和 Windows 的 x86_64 分发包。
服务策略、自定义路径、退出码与恢复流程见源码仓库 docs/deployment/ 下的
首次部署与安装指南、升级迁移与恢复指南。
`;
}

function dependenciesText(metadata, lockSha256, platform) {
  const members = metadata.members.map((member) => `- \`${member}\``).join("\n");
  const folders = platform === "windows" ? ["", "windows"] : [""];
  const notices = folders.map((folder) => {
    const source = path.join(REPO_ROOT, "packaging", folder, "THIRD-PARTY-NOTICES.txt");
    if (!fs.lstatSync(source).isFile()) fail("third-party notices must be a regular file");
    const text = fs.readFileSync(source, "utf8");
    if (!text.trim() || !text.endsWith("\n") || text.includes("~~~~")) {
      fail("invalid third-party notices");
    }
    return text;
  });
  return `# NexCab 依赖说明

nexcab 与 nexcabd 由 Rust workspace 构建。构建依赖（含补丁 crate）以
\`Cargo.lock\` 为准，生成本包时其 SHA-256 为 \`${lockSha256}\`。
${platform === "windows" ? `
Windows 安装使用 PowerShell（含 Expand-Archive）；仅注册服务时需要系统
.NET Framework v4 的 csc.exe。升级需要本机 NTFS、Node.js 22 与 Python 3.12
标准库，并随包提供 Koffi 3.5.1 的 Win32 x64 原生模块与运行文件；MIT 许可见
\`upgrade/node_modules/koffi/LICENSE.txt\`。` : `
Linux 可执行文件的系统库要求取决于实际构建目标及链接方式。安装和卸载需要
\`flock\`；存在升级账本时，安装、卸载和服务启动/启用还需 Python 3 检查账本。
离线升级需要 \`flock\`、Node.js ≥ 20 与 Python ≥ 3.11（标准库 sqlite3/tomllib）。`}

workspace 成员（版本统一继承根 \`Cargo.toml\`）：

${members}

NexCab 的 MIT 许可证全文见包内 \`LICENSE\`。第三方依赖适用各自的许可证。

## 第三方声明与许可文本

~~~~text
${notices.join("\n")}~~~~
`;
}

function buildArchive(options) {
  if (!["linux", "windows"].includes(options.platform || "")) {
    fail("--platform must be linux or windows");
  }
  const platform = options.platform;
  if (options.windowsUpgradeArchives && platform !== "windows") fail("--windows-upgrade-archives requires Windows packaging");
  if (platform === "windows" && !options.windowsUpgradeArchives) {
    fail("Windows packaging requires --windows-upgrade-archives pointing to the two locked Koffi tarballs");
  }
  const arch = options.arch || (platform === "windows" ? "x86_64" : "x86_64");
  if (!/^[A-Za-z0-9_-]+$/.test(arch)) fail(`invalid architecture: ${arch}`);
  const outDir = path.resolve(options.out || path.join(REPO_ROOT, "dist"));
  const metadata = workspaceMetadata();
  const version = options.version || metadata.version;
  if (!VALID_VERSION.test(version)) fail(`invalid version: ${version}`);
  // Optional successor-upgrade declaration; null for a default build.
  const upgradeDescriptor = loadUpgradeDescriptor(options.upgrade);
  const channel = channelInfo();
  const { binaries, versions } = locateBinaries(options, platform, arch);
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
      fs.copyFileSync(binaries[key], path.join(staging, "bin", name));
      fs.chmodSync(path.join(staging, "bin", name), 0o755);
    }
    const buildArgs = options.binDir
      ? `prebuilt binaries from --bin-dir ${options.binDir}`
      : "cargo build --locked --release --bins";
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
    // Attach the successor-upgrade declaration (if any) before the manifest is
    // serialized; the extra descriptor files are staged by packagedFileList.
    if (upgradeDescriptor) {
      manifest.upgrade = upgradeDescriptor.upgrade;
    }
    manifest.files = packagedFileList(platform, staging, manifest, upgradeDescriptor, options.windowsUpgradeArchives);
    fs.writeFileSync(
      path.join(staging, "manifest.json"),
      `${JSON.stringify(manifest, null, 2)}\n`,
    );

    // SHA256SUMS covers every packaged file including manifest.json.
    const sumLines = [];
    const walkStaging = (dir, prefix) => {
      for (const entry of fs
        .readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => a.name.localeCompare(b.name))) {
        const full = path.join(dir, entry.name);
        const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          walkStaging(full, relative);
        } else if (entry.isFile() && entry.name !== "SHA256SUMS") {
          sumLines.push(`${fileSha256(full)}  ${relative}`);
        }
      }
    };
    walkStaging(staging, "");
    sumLines.sort();
    fs.writeFileSync(path.join(staging, "SHA256SUMS"), `${sumLines.join("\n")}\n`);

    fs.mkdirSync(outDir, { recursive: true });
    const baseName = `nexcab-${version}-${platform}-${arch}`;
    let archivePath;
    if (platform === "linux") {
      archivePath = path.join(outDir, `${baseName}.tar.gz`);
      fs.writeFileSync(archivePath, createTarGz(staging));
    } else {
      archivePath = path.join(outDir, `${baseName}.zip`);
      createZip(staging, archivePath, manifest.files);
    }
    const digest = fileSha256(archivePath);
    fs.writeFileSync(path.join(outDir, `${path.basename(archivePath)}.sha256`), `${digest}  ${path.basename(archivePath)}\n`);
    console.log(`packaged ${archivePath}`);
    console.log(`sha256 ${digest}`);
  } finally {
    cleanup();
  }
}

// --- Minimal deterministic tar (ustar) + gzip writer ----------------------

function tarHeader(name, size, mode, typeflag = "0") {
  const header = Buffer.alloc(512);
  const writeString = (offset, value) => {
    Buffer.from(value, "utf8").copy(header, offset);
  };
  const writeOctal = (offset, value, digits) => {
    const text = value.toString(8).padStart(digits - 1, "0");
    writeString(offset, text);
    header[offset + digits - 1] = 0;
  };
  writeString(0, name); // name
  writeOctal(100, mode, 8); // mode
  writeOctal(108, 0, 8); // uid
  writeOctal(116, 0, 8); // gid
  writeOctal(124, size, 12); // size
  writeOctal(136, FIXED_MTIME, 12); // mtime
  header.write("        ", 148, 8, "ascii"); // checksum placeholder (spaces)
  header[156] = Buffer.from(typeflag, "ascii")[0];
  writeString(157, ""); // linkname
  writeString(257, "ustar\0"); // magic
  writeString(263, "00"); // version
  writeString(265, "nexcab"); // uname
  writeString(277, "nexcab"); // gname
  let checksum = 0;
  for (const byte of header) checksum += byte;
  writeOctal(148, checksum, 8);
  return header;
}

function createTarGz(staging) {
  const entries = [];
  const walk = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        entries.push({ name: `${relative}/`, dir: true });
        walk(full, relative);
      } else if (entry.isFile()) {
        entries.push({ name: relative, data: fs.readFileSync(full), mode: fs.statSync(full).mode & 0o7777 });
      } else {
        fail(`refusing to package a non-regular file: ${full}`);
      }
    }
  };
  walk(staging, "");
  const parts = [];
  for (const entry of entries) {
    if (entry.dir) {
      const header = tarHeader(entry.name, 0, 0o755, "5");
      parts.push(header);
      continue;
    }
    const padded = Math.ceil(entry.data.length / 512) * 512;
    const block = Buffer.alloc(padded);
    entry.data.copy(block);
    parts.push(tarHeader(entry.name, entry.data.length, entry.mode));
    parts.push(block);
  }
  parts.push(Buffer.alloc(1024)); // end-of-archive marker
  return zlib.gzipSync(Buffer.concat(parts), { level: 9, mtime: 0 });
}

// --- Windows zip via python3 (fixed timestamps and permissions) -----------

function createZip(staging, archivePath, files) {
  const script = `
import json, sys, zipfile
staging, out, entries_path = sys.argv[1], sys.argv[2], sys.argv[3]
entries = json.load(open(entries_path, "r", encoding="utf-8"))
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for entry in entries:
        info = zipfile.ZipInfo(entry["path"], date_time=(1980, 1, 1, 0, 0, 0))
        info.external_attr = (int(entry["mode"], 8) & 0xFFFF) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(entry["source"], "rb") as source:
            archive.writestr(info, source.read())
`;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-zip-"));
  try {
    // Zip every staged file (manifest.json and SHA256SUMS included); modes
    // come from the manifest record where available.
    const modes = new Map(files.map((entry) => [entry.path, entry.mode]));
    const entries = [];
    const walk = (dir, prefix) => {
      for (const entry of fs
        .readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => a.name.localeCompare(b.name))) {
        const full = path.join(dir, entry.name);
        const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          walk(full, relative);
        } else if (entry.isFile()) {
          entries.push({
            path: relative,
            mode: modes.get(relative) || "0644",
            source: full,
          });
        }
      }
    };
    walk(staging, "");
    const entriesPath = path.join(workDir, "entries.json");
    fs.writeFileSync(entriesPath, JSON.stringify(entries));
    run("python3", ["-c", script, staging, archivePath, entriesPath]);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

// --- Package verification --------------------------------------------------

function readTarEntries(archivePath) {
  const compressed = fs.readFileSync(archivePath);
  const tar = zlib.gunzipSync(compressed);
  const entries = [];
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break; // end marker
    const readString = (start, length) =>
      header.subarray(start, start + length).toString("utf8").replace(/\0.*$/s, "");
    const readOctal = (start, length) => {
      const text = readString(start, length).trim();
      return text ? parseInt(text, 8) : 0;
    };
    const name = readString(0, 100);
    const mode = readOctal(100, 8);
    const size = readOctal(124, 12);
    const typeflag = String.fromCharCode(header[156]);
    const dataStart = offset + 512;
    const data = tar.subarray(dataStart, dataStart + size);
    if (data.length !== size) fail(`archive ${archivePath} is truncated at ${name}`);
    entries.push({ name, mode, typeflag, data: Buffer.from(data) });
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return entries;
}

function zipEntryInfo(archivePath) {
  const script = `
import json, sys, zipfile
info = []
with zipfile.ZipFile(sys.argv[1], "r") as archive:
    for entry in archive.infolist():
        info.append({
            "filename": entry.filename,
            "mode": (entry.external_attr >> 16) & 0xFFFF,
            "size": entry.file_size,
            "symlink": (entry.external_attr >> 16) & 0o170000 == 0o120000,
        })
print(json.dumps(info))
`;
  const result = spawnSync("python3", ["-c", script, archivePath], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.status !== 0) {
    fail(`python3 zip inspection failed: ${(result.stderr || "").trim().slice(0, 500)}`);
  }
  return JSON.parse(result.stdout);
}

function extractZip(archivePath, destination) {
  const script = `
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "r") as archive:
    archive.extractall(sys.argv[2])
`;
  const result = spawnSync("python3", ["-c", script, archivePath, destination], {
    encoding: "utf8",
  });
  if (result.status !== 0) {
    fail(`python3 zip extraction failed: ${(result.stderr || "").trim().slice(0, 500)}`);
  }
}

function safeRelative(name) {
  if (!name || name.startsWith("/") || name.includes("\\") || /^[A-Za-z]:/.test(name)) return false;
  const parts = name.split("/");
  return !parts.includes("..") && !parts.includes("");
}

function verifyPackage(archivePath, expected) {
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
  const actualDigest = fileSha256(archivePath);
  if (actualDigest !== expectedDigest) {
    fail(`external SHA-256 mismatch: expected ${expectedDigest}, got ${actualDigest}`);
  }

  const isZip = archivePath.endsWith(".zip");
  const isTar = archivePath.endsWith(".tar.gz") || archivePath.endsWith(".tgz");
  if (!isZip && !isTar) fail(`unsupported archive format: ${archivePath}`);

  // Collect normalized entries; reject symlinks. Every entry — directory
  // entries included — is then path-checked before anything is extracted.
  let entries;
  const entryModes = {};
  if (isTar) {
    const raw = readTarEntries(archivePath);
    for (const entry of raw) {
      if (entry.typeflag === "2") fail(`archive contains a symlink: ${entry.name}`);
    }
    entries = raw.map((entry) => ({
      name: entry.name,
      typeflag: entry.typeflag,
      isDir: entry.typeflag === "5" || entry.name.endsWith("/"),
      mode: entry.mode,
      data: entry.data,
    }));
  } else {
    entries = zipEntryInfo(archivePath).map((meta) => ({
      name: meta.filename,
      isDir: meta.filename.endsWith("/"),
      mode: meta.mode,
      symlink: meta.symlink,
    }));
    for (const entry of entries) {
      if (entry.symlink) fail(`archive contains a symlink: ${entry.name}`);
    }
  }
  for (const entry of entries) {
    if (!entry.isDir) entryModes[entry.name] = entry.mode;
  }

  // Every entry — directory entries included — must be a safe relative path
  // before anything is extracted, so extraction can never create paths
  // outside the temporary directory. Duplicates and unexpected (stray or
  // empty) directory entries are rejected as well.
  const fileNames = new Set();
  const dirNames = new Set();
  for (const entry of entries) {
    const base = entry.name.endsWith("/") ? entry.name.slice(0, -1) : entry.name;
    if (!safeRelative(base)) fail(`archive contains an unsafe path: ${entry.name}`);
    if (entry.isDir) {
      if (dirNames.has(base)) fail(`archive contains a duplicate directory entry: ${entry.name}`);
      dirNames.add(base);
    } else {
      if (fileNames.has(base)) fail(`archive contains a duplicate entry: ${entry.name}`);
      fileNames.add(base);
    }
  }
  for (const dir of dirNames) {
    let expected = false;
    for (const file of fileNames) {
      if (file.startsWith(`${dir}/`)) {
        expected = true;
        break;
      }
    }
    if (!expected) fail(`archive contains an unexpected directory entry: ${dir}/`);
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-verify-"));
  try {
    let manifestData;
    if (isTar) {
      for (const entry of entries) {
        if (entry.typeflag !== "0" && entry.typeflag !== "5") {
          fail(`archive contains an unsupported entry type: ${entry.name}`);
        }
        const target = path.join(workDir, entry.name);
        if (entry.isDir) {
          fs.mkdirSync(target, { recursive: true });
          continue;
        }
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, entry.data);
        fs.chmodSync(target, entry.mode & 0o7777);
      }
      const manifestPath = path.join(workDir, "manifest.json");
      if (!fs.existsSync(manifestPath)) fail("archive is missing manifest.json");
      manifestData = fs.readFileSync(manifestPath);
    } else {
      extractZip(archivePath, workDir);
      const manifestPath = path.join(workDir, "manifest.json");
      if (!fs.existsSync(manifestPath)) fail("archive is missing manifest.json");
      manifestData = fs.readFileSync(manifestPath);
    }

    const manifest = JSON.parse(manifestData.toString("utf8"));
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
      if (!safeRelative(entry.path)) fail(`manifest lists an unsafe path: ${entry.path}`);
      if (listed.has(entry.path)) fail(`manifest lists a duplicate path: ${entry.path}`);
      listed.add(entry.path);
      const target = path.join(workDir, entry.path);
      if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
        fail(`manifest file missing from archive: ${entry.path}`);
      }
      const data = fs.readFileSync(target);
      if (data.length !== entry.size) {
        fail(`manifest size mismatch for ${entry.path}: ${data.length} != ${entry.size}`);
      }
      if (sha256(data) !== entry.sha256) {
        fail(`manifest digest mismatch for ${entry.path}`);
      }
      const mode = entryModes[entry.path];
      if (mode === undefined) fail(`archive has no mode for manifest file ${entry.path}`);
      if ((mode & 0o7777).toString(8).padStart(4, "0") !== entry.mode) {
        fail(`manifest mode mismatch for ${entry.path}: archive ${(mode & 0o7777).toString(8)} != ${entry.mode}`);
      }
    }
    // Reject unexpected files in the archive beyond the manifest and the
    // fixed companions (manifest.json itself and SHA256SUMS).
    for (const name of fileNames) {
      if (listed.has(name)) continue;
      if (name === "SHA256SUMS" || name === "manifest.json") continue;
      fail(`archive contains a file that is not in the manifest: ${name}`);
    }
    console.log(`verified ${archivePath}`);
    console.log(`  version ${manifest.version}, platform ${manifest.platform}, arch ${manifest.arch}`);
    console.log(`  ${manifest.files.length} manifest files verified`);
    return manifest;
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.verify) {
    verifyPackage(path.resolve(options.verify), {
      platform: options.platform,
      arch: options.arch,
    });
    return;
  }
  buildArchive(options);
}

// The offline checker renders the canonical document from trusted source
// inputs. Importing this module must never build or extract a package.
module.exports = { dependenciesText };

if (require.main === module) {
  try {
    main();
  } catch (error) {
    if (!(error instanceof PackageError)) throw error;
    console.error(`package.js: error: ${error.message}`);
    process.exit(1);
  }
}
