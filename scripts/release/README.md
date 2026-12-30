# 首发包离线核对

在 Linux 上使用 Node.js 20+，从源码根目录执行 `npm ci --ignore-scripts --no-audit --no-fund` 安装锁定的工具依赖。离线使用时请提前准备覆盖 `package-lock.json` 的 npm 缓存。工具只读输入，为包副本创建临时目录，调用 [S3 包检查](../build/package.js)，退出时清理。不会执行包内程序、安装服务、创建 Git 引用或联系发布端点。夹具测试无需网络或 Rust 构建环境。

```sh
node --test tests/release/test_rehearse.js
node scripts/release/rehearse.js --manifest "$MANIFEST" \
  --trust "$RECEIPT" --trust-sha256 "$PIN" --tag v0.1.0
```

标准输出为 JSON，标准错误为人工提示。退出 0 仅代表供核对的离线材料通过本工具检查。`release_authorized` 始终为假。禁止用夹具、包内清单或与待验包同渠道提供的摘要代替独立验收。

## 只读输入

从验收使用的冻结源码运行。发布清单与两包放在同一目录。使用 [S2 版本检查](../checks/versions.js) 的清单字段，摘要按文件原始字节计算 SHA-256，小写十六进制。

- `version` 取工作区产品号，`tag` 为拟用正式标签。受控快照用 `channel=dev`、`source_commit=null`，`source_tree` 为实际导出的 Git 树。须从 Git 工作区外的独立导出构建，包内来源为 unknown，程序显示 `+dev.unknown`。正式包用 `channel=release`，提交及树均为 40 位且与包内干净来源一致。不得把快照改名为正式包。
- `approvals` 填入互异的 `review`、`qa`、`owner` 审批记录标识。`packages` 为两条记录，每条含 `platform`（linux 或 windows）、`arch`（x86_64）、`version`、`path`（打包脚本生成的原文件名）、`size`（字节数）及 `sha256`。
- 独立验收人从受信渠道交付验收记录及其外部摘要 `PIN`。记录含 `manifest_sha256`、`source_tree`、`baseline_commit`、已用标签列表 `used_tags` 和同树的完整 `version_check` 对象。后者取自有 Git 历史的候选工作树运行 `node scripts/checks/versions.js --mode pr --baseline … --frozen … --declaration … --json` 的成功输出。缺少受信基准或审批时停止。工具检查报告字段，报告与候选的绑定及审批人权限须由独立验收人核实。
- 记录的 `accepted.linux`、`accepted.windows` 各含验收包 `sha256`、独立干净复构包 `rebuild_sha256`、原生 `native_versions`（键为 nexcab、nexcabd，值为各自 `--version` 完整去尾换行输出）。复构须从同一树、同一锁及工具链按原步骤向新目录构建，保留两份包。摘要有差异即阻断，逐文件核实清单、程序与归档元数据，禁止覆盖原验收包或补填相同值。

[测试夹具](../../tests/release/fixtures.js) 展示字段结构，使用合成数据验证两种归档及异常路径，不能证明实机通过。敏感扫描只覆盖常见私钥头、个人路径与测试哨兵，须另做人工内容审查。核对包清单声明 MIT 许可证，且包内 LICENSE 与仓库许可全文一致。正式发布还需确认最终提交、运行正式标签检查、核验远端保护策略和签发授权。

若发现坏包，先停止分发，保全原包、验收记录和摘要，按平台与版本通知受影响用户。首发无正式前版，原型数据目录须隔离。无已证实的恢复路径时停服保留数据，等待修复。修复后使用新版本和新标签重新构建、双平台验收并复核审批，不覆盖旧制品。

## 第三方声明

两平台的 DEPENDENCIES.md 均附有 [Cargo 依赖声明](../../packaging/THIRD-PARTY-NOTICES.txt)和[标准库与原生运行库声明](../../packaging/TOOLCHAIN-NOTICES.txt)。离线核对按两平台的原生包清单逐项检查文件和权限，并从受控源码和锁文件生成依赖说明，与包内副本逐字节核对。普通 `package.js --verify` 检查归档自身的一致性。

更换工具链、依赖、特性、目标或补丁时，在 Linux 上用固定 Rust 工具链及其 `rust-docs` 组件复核声明。预先准备三个 x86_64 目标的 Cargo 缓存，并按[工程说明](../../docs/README.md)离线准备 russh。

```sh
node scripts/release/notices.js
```

[核对工具](notices.js)按 `cargo tree --locked --offline --edges normal` 读取 CLI 与守护进程在 Linux GNU、Linux musl 和 Windows MSVC 下的依赖并集。它按锁中摘要核对归档，补丁使用固定的上游 SHA-256。需要更新时，用 `--print rust` 输出到独立临时文件。复核差异和归属后再替换源文件，重新执行上面的检查并重打受影响的包。

上述命令只生成 Cargo 依赖声明，其中包含过程宏。发布负责人还要单独复核并维护 `TOOLCHAIN-NOTICES.txt`。两个文件共用文本编号，正文不得缺失或对应多个版本的内容。

1. 按每个平台的实际编译器、目标和链接选项核对标准库与原生模块。保留链接记录，检查最终二进制的导入表与静态代码来源。Linux 首发的两个程序都应为 x86_64 静态 PIE，确认没有 ELF 解释器或共享库依赖。Windows 须分别核对两个程序的 DLL 导入和链接映射，确认 Visual C++ 运行库及 UCRT 静态链接，并记录 Windows 系统 DLL。
2. 根据编译器对应的官方发行清单验证 `rust-src` 的 SHA-256。核对 `library/Cargo.lock`、`library/vendor` 中的具体组件版本与许可文件，以及标准库自身的署名和例外。外部组件可用锁中摘要核实对应的 crates.io 归档。逐项比对原生运行库与启动对象的上游声明。以实际链接来源为准，同一构建环境可能包含多套库。
3. 复算两份声明的文本索引，核对原始许可、署名和例外条款。归档中的独立声明文件可能无法覆盖源码内的所有署名。发现遗漏或新的上游修改时，先补齐并复核材料，再重新打包、验收和冻结。

## 正式首发核对

[首发操作指南](../../docs/development/2026-12-28-首发操作指南.md)说明执行顺序与责任。[first.js](first.js) 只核对首次 `v0.1.0` 建标前和建标后的材料。它复用 [rehearse.js](rehearse.js) 检查两个正式包，用[版本检查器](../checks/versions.js)重新验证受信输入。运行环境为 Linux、Node.js 20+、Git 完整历史和已准备好离线依赖的项目 Rust 工具链。检查脚本自身须经独立核准。它不会写真实台账、创建引用、上传或公开制品。

### 输入文件

使用一次性、禁止并发改写的只读材料副本。所有 JSON 使用 UTF-8，摘要按文件原始字节计算，均使用小写十六进制 SHA-256。准备两个在源码树以外、互不包含的独立目录。脚本仅比对内容，受信材料和摘要必须从独立渠道取得。

- **暂存目录**只放 `manifest.json`、两份正式归档以及各自的原始 `.sha256` 文件。沿用上文正式清单格式，`size` 是正整数字节数。清单另含下列 `versions` 对象，表示[首发基线](../../docs/architecture/2026-12-24-首次部署版本契约.md#首发版本值)。其他构建参数、目标、工具链、安装与限制说明由验收人逐项核实。
- **受信目录**保存下表列出的文件。`binding` 对象始终含同一组 `group`、`tag`、`source_commit`、`source_tree`、`manifest_sha256`。如需把内部清单交给用户，先核对可公开字段，不能把内部材料上传到分发区。

```json
{
  "node": "1.0", "enrollment": "1.0", "admin": "1.0",
  "capabilities": {"tcp": 1, "tcp.complete": 1, "websocket": 1},
  "sqlite": {"application_id": "0x4E584342", "user_version": 1},
  "aliases": 1
}
```

| 文件 | 核对内容 |
| --- | --- |
| `candidate.json` | 已验收的候选清单，`channel=candidate`，含 `version`、`tag`、`source_commit`、`source_tree` 及双平台 `packages`。要求正式提交沿用候选历史，实际候选包及审批由负责人留存，脚本只核对登记和源码。 |
| `frozen.json`、`declaration.json` | 实际交给版本检查器的外部冻结清单和完整变更声明。此入口固定用 JSON。声明的 `approver`、精确重置条目的审批人以及清单的 `approvals.owner` 必须引用同一负责人标识。不要修改已批文件来拼出匹配。其他格式由保管方按原件另行核准。 |
| `receipt.json` | 上文独立验收回执。原样保存建标前的 `used_tags` 和同一正式提交的完整 PR 报告。不能在建标后向旧回执追加本次标签，也不能删除旧历史。 |
| `review.json`、`qa.json`、`owner.json` | 每份含 `role`、`id`、`actor`、`decision`、`binding`。`role` 是同名角色，`id` 与清单预留的该角色标识一致，`actor` 是独立身份标识，`decision` 必须为 `approved`。三份记录必须有不同的标识和不同的实际审批人。 |
| `reset.json` | 只接受由外部负责人针对本次正式组签发的首发重置授权。含 `decision=approved`、`binding` 及与输入清单相同的 `candidate_manifest_sha256`、`frozen_sha256`、`declaration_sha256`、`approval_sha256`。 |
| `inputs.json` | 一次冻结的 `group`、`candidate_manifest_sha256`、`frozen_sha256`、`declaration_sha256`、`receipt_sha256`、`reset_sha256` 和 `approval_sha256`。最后一项是以 `review`、`qa`、`owner` 为键的三份文件摘要。其余摘要依次对应候选清单、冻结清单、声明、回执和首发授权。 |
| `state.json` | 当前台账与远端观察的受信只读导出，含 `binding`、`inputs_sha256`、`state`、`reset` 和 `remote_tag_target`。最后一项为建标前已确认不存在时的 `null`，或建标后远端标签实际解引用的提交号。无法查证时停止。 |

### 核对命令

从干净的 S_f 执行，源码外另备两组受信的 Linux 原生编译输出。`DEV_BIN` 是同一提交的开发构建目录，`RELEASE_BIN` 是正式构建目录，两者下各有 `nexcab` 和 `nexcabd`。检查器会运行所选程序的 `--version`，须先独立核实身份和内容，不能指向暂存包、解包目录或由待验材料指定的程序。两平台原生输出及复构仍各自验收。

制作独立回执时，将以下命令的完整 JSON 作为 `version_check`，并核实退出码为 0。`TRUST` 指向受信目录，`MANIFEST` 指向暂存目录的清单。其余操作使用同一批只读文件。

```sh
node scripts/checks/versions.js --mode pr --check-ci --json \
  --frozen "$TRUST/frozen.json" --declaration "$TRUST/declaration.json" \
  --bin-nexcab "$DEV_BIN/nexcab" --bin-nexcabd "$DEV_BIN/nexcabd"
```

建标前从外部保管方取得原始 `inputs.json` 的独立摘要 `INPUTS_PIN` 和本次 `state.json` 的独立摘要 `STATE_PIN`。首次检查只受理 `none` 与 `reset-available`，已完成预检的同组续办只受理 `preflight-verified` 与 `reset-reserved`。续办必须取原始预检记录中的 `INPUTS_PIN`。

```sh
node scripts/release/first.js release-preflight \
  --manifest "$MANIFEST" --state "$TRUST/state.json" \
  --state-sha256 "$STATE_PIN" --inputs-sha256 "$INPUTS_PIN" \
  --dev-bin-dir "$DEV_BIN"
```

仅在外部负责人完成首次预检登记、单独获准建标、核实本地和远端标签指向并记下 `tag-created` 后，才执行下一条。使用**新的状态导出和对应的独立摘要**，仍从原预检记录取得同一个 `INPUTS_PIN`，不从新状态文件自行推导。脚本要求 `reset-reserved` 并额外运行 `--mode tag`。本地缺少引用、远端与本地不一致、标签已建但台账尚未补记时，停止并按指南核实现场。

```sh
node scripts/release/first.js release-verify \
  --manifest "$MANIFEST" --state "$TRUST/state.json" \
  --state-sha256 "$STATE_PIN" --inputs-sha256 "$INPUTS_PIN" \
  --dev-bin-dir "$DEV_BIN" --release-bin-dir "$RELEASE_BIN"
```

仅将退出 0 且 `checks_passed=true` 解释为本地检查通过。`release_authorized` 始终为假。脚本不连接远端，不判断外部权限、台账的真实性和时效性，也不负责已验证后的续传、发布、激活、撤回或恢复。后续状态沿用[发布规则](../../docs/development/2026-12-24-版本与发布规则.md)。

在项目根目录运行 `node --test tests/release/test_*.js` 可复验[合成材料](../../tests/release/test_first.js)。测试中 Git 现场和版本结果为模拟输入，两种格式的归档由真实检查器核对，不能据此申请真实发布。

## Linux 快照单包预检

在 Git 工作区外从受控树干净导出，使用已准备好依赖的 Linux 构建环境。以下 Bash 示例要求 `OUT` 指向全新的专属输出目录，`CARGO_HOME` 指向已准备好的依赖目录。构建前按[工程说明](../../docs/README.md)准备 russh。两次复构使用相同的虚拟路径，实际构建目录可以不同。若构建另有必须保留的编译参数，应合并到同一组参数中并记录。

```bash
(
  set -eu
  umask 022
  npm ci --offline --ignore-scripts --no-audit --no-fund
  export NEXCAB_RELEASE_CHANNEL=dev
  export CARGO_NET_OFFLINE=true
  export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:?}=/cargo"$'\x1f'"--remap-path-prefix=$PWD=/src"
  node scripts/build/package.js --platform linux --arch x86_64 --out "${OUT:?}"
)
node scripts/release/preflight.js "$OUT/nexcab-0.1.0-linux-x86_64.tar.gz" "$SHA256"
```

`--remap-path-prefix` 用于避免 Rust 程序包含源码或依赖缓存中的个人路径。仍有敏感路径时检查其他构建输入并重新构建。打包器在 Linux tar 与 Windows zip 内写入统一的文件权限。两种包的 `manifest.json` 和 `SHA256SUMS` 均须为 0644。

`SHA256` 从独立可信记录取得。预检复用完整核对中的包检查，仅核对单个 Linux 开发快照及清单内版本，不运行包内程序，也不检查原生验收、复构、Windows、审批及标签。`linux_preflight=true` 仅表示单包通过，`offline_checks` 和 `release_authorized` 始终为假。

## Windows 快照冷构建

在 Windows x64 的独立 x64 MSVC PowerShell 会话运行。首发快照配方使用
`x86_64-pc-windows-msvc`、Rust/Cargo 1.100.0、MSVC 14.44.35207、Windows SDK
10.0.26100.0 和 Node.js 22.14.0。`node`、`npm`、`cl.exe`、
`link.exe`、`dumpbin.exe`、`tar.exe` 和构建依赖所需的 `cmake` 须在该会话的 `PATH` 中。两轮使用相同的
工具安装、依赖归档与编译环境。进入会话前清除额外的 `CL`、`_CL_`、Cargo 编译器、
目标和编译参数覆盖，并检查源码、祖先目录及 `CARGO_HOME` 没有额外的 Cargo 配置。

选择本机固定 NTFS 卷上的专用构建根，以下配方要求该路径只含 ASCII 字母、数字、
连字符、下划线、点和路径分隔符。在根下提前放置：

- `source.tar`：从冻结树导出且成员位于归档根的源码归档，以及独立记录的归档
  SHA-256 和源树指纹。构建根须在 Git 工作区外，`a` 和 `b` 须为全新目录。
- `russh-0.66.2.crate`：原始 russh 归档，由[准备脚本](../build/prepare-russh.js)
  离线校验并应用项目补丁。
- `rt`：独立的 Rust 1.100.0 MSVC 工具链目录，包含 `bin/rustc.exe`、`bin/cargo.exe`。
- `cargo`：已按 `Cargo.lock` 准备的离线 Cargo 缓存。
- `npm-cache`：从受信来源准备的离线 npm 缓存，须覆盖 `package-lock.json` 中的依赖。

填入实际的 `$buildRoot` 和冻结记录中的 `$sourceSha256`。两轮分别校验并解开同一份
归档到新目录，再用各自的目标、输出和临时目录调用同一个打包入口。

```powershell
$ErrorActionPreference = 'Stop'
$buildRoot = (Resolve-Path -LiteralPath 'C:\path\to\build-root').Path
$sourceArchive = Join-Path $buildRoot 'source.tar'
$sourceSha256 = 'REPLACE_WITH_FROZEN_SOURCE_SHA256'
if ($buildRoot -notmatch '^[A-Za-z]:\\[A-Za-z0-9_.\\-]+$') { throw 'Invalid build root' }
if ($env:VCToolsInstallDir -notmatch '\\14\.44\.35207\\?$' -or
    $env:WindowsSDKVersion -notmatch '^10\.0\.26100\.0\\?$') { throw 'Unexpected MSVC or SDK version' }
$rustRoot = Join-Path $buildRoot 'rt'
$env:PATH = "$rustRoot\bin;$env:PATH"
if ((& rustc --version) -notmatch '^rustc 1\.100\.0 ' -or
    (& cargo --version) -notmatch '^cargo 1\.100\.0 ' -or
    (& node --version) -ne 'v22.14.0') { throw 'Unexpected build tool version' }
if ((& rustc -vV) -notcontains 'host: x86_64-pc-windows-msvc') { throw 'Unexpected Rust host' }

$env:CARGO_HOME = "$buildRoot\cargo"
$env:CARGO_NET_OFFLINE = 'true'
$env:CARGO_BUILD_JOBS = '8'
$env:AWS_LC_SYS_PREBUILT_NASM = '1'
$env:NEXCAB_RELEASE_CHANNEL = 'dev'
$shortRoot = (& $env:ComSpec /d /c "for %I in ($buildRoot) do @echo %~sI").Trim()
if ($LASTEXITCODE -ne 0 -or !$shortRoot -or !(Test-Path -LiteralPath "$shortRoot\source.tar")) {
    throw 'Could not resolve the short build root'
}
$env:CL = "/experimental:deterministic /pathmap:$buildRoot=C:\build"
if ($shortRoot -ne $buildRoot) { $env:CL += " /pathmap:$shortRoot=C:\build" }

$checkPaths = @'
const fs = require("node:fs");
const { readZip } = require("./scripts/lib/archive.js");
const [archive, ...roots] = process.argv.slice(2);
const needles = roots.flatMap((root) => {
  const value = root.toLowerCase();
  return [value.replaceAll("\\", "/"), value.replaceAll("/", "\\")]
    .flatMap((variant) => ["ascii", "utf16le"].map((encoding) => Buffer.from(variant, encoding)));
});
readZip(fs.readFileSync(archive)).then((entries) => {
  for (const member of ["bin/nexcab.exe", "bin/nexcabd.exe"]) {
    const { data } = entries.find((entry) => entry.name === member);
    const contents = Buffer.from(data);
    for (let index = 0; index < contents.length; index++) {
      if (contents[index] >= 65 && contents[index] <= 90) contents[index] += 32;
    }
    if (needles.some((needle) => contents.includes(needle))) throw new Error("Build path retained in " + member);
  }
}).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
'@

foreach ($lane in 'a', 'b') {
    if (Test-Path -LiteralPath "$buildRoot\$lane") { throw 'Build lane already exists' }
    $source = "$buildRoot\$lane\src"
    $out = "$buildRoot\$lane\out"
    $env:CARGO_TARGET_DIR = "$buildRoot\$lane\target"
    $env:TEMP = "$buildRoot\$lane\tmp"
    $env:TMP = $env:TEMP
    $null = New-Item -ItemType Directory -Path $source, $out, $env:CARGO_TARGET_DIR, $env:TEMP
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $sourceArchive).Hash -ne $sourceSha256) {
        throw 'Frozen source archive digest mismatch'
    }
    & tar.exe -xf $sourceArchive -C $source
    if ($LASTEXITCODE) { throw 'Frozen source extraction failed' }
    $lockPath = Join-Path $source 'Cargo.lock'
    $lockSha256 = (Get-FileHash -LiteralPath $lockPath).Hash
    $russhCache = Join-Path $source 'target\russh-patched'
    $null = New-Item -ItemType Directory -Path $russhCache
    Copy-Item -LiteralPath "$buildRoot\russh-0.66.2.crate" -Destination $russhCache
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        "--remap-path-prefix=$env:USERPROFILE=/user"
        "--remap-path-prefix=$buildRoot=/build"
        "--remap-path-prefix=$env:CARGO_HOME=/cargo"
        "--remap-path-prefix=$source=/src"
        "--remap-path-prefix=$env:CARGO_TARGET_DIR=/target"
        "--remap-path-prefix=$rustRoot=/rust"
        '-C'
        'link-arg=/Brepro'
    ) -join [char]31
    Push-Location -LiteralPath $source
    try {
        & npm ci --offline --ignore-scripts --no-audit --no-fund --cache "$buildRoot\npm-cache"
        if ($LASTEXITCODE) { throw 'Locked Node.js dependencies unavailable' }
        & node scripts/build/prepare-russh.js --offline
        if ($LASTEXITCODE) { throw 'russh preparation failed' }
        & node scripts/build/package.js --platform windows --arch x86_64 --out $out
        if ($LASTEXITCODE) { throw 'Windows packaging failed' }
        $archive = Get-ChildItem -LiteralPath $out -Filter 'nexcab-*-windows-x86_64.zip' -File
        if (@($archive).Count -ne 1) { throw 'Expected one Windows package' }
        & node scripts/build/package.js --verify $archive.FullName --platform windows --arch x86_64
        if ($LASTEXITCODE) { throw 'Windows package verification failed' }
        foreach ($name in 'nexcab', 'nexcabd') {
            $binary = "$env:CARGO_TARGET_DIR\x86_64-pc-windows-msvc\release\$name.exe"
            $version = & $binary --version
            if ($LASTEXITCODE -ne 0 -or @($version).Count -ne 1 -or $version -cne "$name 0.1.0+dev.unknown") {
                throw "Unexpected native version: $name"
            }
            Write-Output "$lane $version"
            & dumpbin.exe /nologo /dependents $binary
            if ($LASTEXITCODE) { throw "Could not inspect DLL dependencies: $name" }
        }
        $checkPaths | & node - $archive.FullName $buildRoot $shortRoot
        if ($LASTEXITCODE) { throw 'Packaged binary path check failed' }
        if ((Get-FileHash -LiteralPath $lockPath).Hash -ne $lockSha256) { throw 'Cargo.lock changed during build' }
    } finally {
        Pop-Location
    }
}
$first = Get-ChildItem -LiteralPath "$buildRoot\a\out" -Filter '*.zip' -File
$second = Get-ChildItem -LiteralPath "$buildRoot\b\out" -Filter '*.zip' -File
if ((Get-FileHash -LiteralPath $first.FullName).Hash -ne (Get-FileHash -LiteralPath $second.FullName).Hash) {
    throw 'Windows packages differ'
}
```

MSVC 同时映射构建根和可用的 8.3 路径别名。Rust 映射从宽到窄排列，链接使用
`/Brepro`。打包器显式选择 `x86_64-pc-windows-msvc`，在环境变量提供的 Rust 参数后追加
`-C target-feature=+crt-static`，并在归档前用 `dumpbin /dependents` 核对两个程序的
DLL 依赖。此配方通过 `CARGO_ENCODED_RUSTFLAGS` 传入全部目标参数，Cargo 配置文件
中的 `rustflags` 不再参与合并。候选与正式 Windows 包使用此原生构建入口。开发环境可通过 `--bin-dir`
打包预构建程序，运行库要求以实际程序为准。路径检查直接读取 ZIP 中的 CLI 和守护进程，
检查长短构建根的正斜杠和反斜杠写法，包括 ASCII 字节和 UTF-16LE。PowerShell 5.1 将 Node.js 源码经标准输入传入，
归档与构建根各自作为参数传递。选择与虚拟前缀 `C:\build` 不相同且互不包含的构建根。

另行保留双轮构建记录，绑定冻结源码归档 SHA-256、树指纹和 `Cargo.lock`，逐轮记录
实际 MSVC/SDK、Rust/Cargo、Node.js、npm、CMake 版本与目标三元组。记录完整构建
命令、`CL`/`_CL_`、按序解码的 `CARGO_ENCODED_RUSTFLAGS` 及影响构建的环境，
包括工具及头文件和库搜索路径、离线设置、并行数、缓存与临时目录及 NASM 设置。
这些来源证明和有效参数不会由打包器自动写全。保留两份原始 ZIP、各自的 `.sha256`
旁车、原生版本输出及两个程序的 `dumpbin /dependents` 输出。`--verify` 检查包与旁车的
一致性。完整离线演练依赖独立验收摘要及受信记录，并按原规则核查包内容。
