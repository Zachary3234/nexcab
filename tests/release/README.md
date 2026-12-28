# 首发包离线核对

在 Linux 上用 Python 3.11+ 标准库、Node.js 20+ 和已有的 `python3` 运行。工具只读输入，为包副本创建临时目录，调用 [S3 包检查](../../scripts/package.js)，退出时清理。不会执行包内程序、安装服务、创建 Git 引用或联系发布端点。夹具测试无需网络和构建环境。

```sh
python3 -B tests/release/test_rehearse.py
python3 -B tests/release/rehearse.py --manifest "$MANIFEST" \
  --trust "$RECEIPT" --trust-sha256 "$PIN" --tag v0.1.0
```

标准输出为 JSON，标准错误为人工提示。退出 0 仅代表供核对的离线材料通过本工具检查。`release_authorized` 始终为假。禁止用夹具、包内清单或与待验包同渠道提供的摘要代替独立验收。

## 只读输入

从验收使用的冻结源码运行。发布清单与两包放在同一目录。使用 [S2 版本检查](../../scripts/check-versions.js) 的清单字段，摘要按文件原始字节计算 SHA-256，小写十六进制。

- `version` 取工作区产品号，`tag` 为拟用正式标签。受控快照用 `channel=dev`、`source_commit=null`，`source_tree` 为实际导出的 Git 树。须从 Git 工作区外的独立导出构建，包内来源为 unknown，程序显示 `+dev.unknown`。正式包用 `channel=release`，提交及树均为 40 位且与包内干净来源一致。不得把快照改名为正式包。
- `approvals` 填入互异的 `review`、`qa`、`owner` 审批记录标识。`packages` 为两条记录，每条含 `platform`（linux 或 windows）、`arch`（x86_64）、`version`、`path`（打包脚本生成的原文件名）、`size`（字节数）及 `sha256`。
- 独立验收人从受信渠道交付验收记录及其外部摘要 `PIN`。记录含 `manifest_sha256`、`source_tree`、`baseline_commit`、已用标签列表 `used_tags` 和同树的完整 `version_check` 对象。后者取自有 Git 历史的候选工作树运行 `node scripts/check-versions.js --mode pr --baseline … --frozen … --declaration … --json` 的成功输出。缺少受信基准或审批时停止。工具检查报告字段，报告与候选的绑定及审批人权限须由独立验收人核实。
- 记录的 `accepted.linux`、`accepted.windows` 各含验收包 `sha256`、独立干净复构包 `rebuild_sha256`、原生 `native_versions`（键为 nexcab、nexcabd，值为各自 `--version` 完整去尾换行输出）。复构须从同一树、同一锁及工具链按原步骤向新目录构建，保留两份包。摘要有差异即阻断，逐文件核实清单、程序与归档元数据，禁止覆盖原验收包或补填相同值。

[测试夹具](test_rehearse.py) 展示字段结构，使用合成数据验证两种归档及异常路径，不能证明实机通过。敏感扫描只覆盖常见私钥头、个人路径与测试哨兵，须另做人工内容审查。核对包清单声明 MIT 许可证，且包内 LICENSE 与仓库许可全文一致。正式发布还需确认最终提交、运行正式标签检查、核验远端保护策略和签发授权。

若发现坏包，先停止分发，保全原包、验收记录和摘要，按平台与版本通知受影响用户。首发无正式前版，原型数据目录须隔离。无已证实的恢复路径时停服保留数据，等待修复。修复后使用新版本和新标签重新构建、双平台验收并复核审批，不覆盖旧制品。

## Linux 快照单包预检

在 Git 工作区外从受控树干净导出，使用已准备好依赖的 Linux 构建环境。以下 Bash 示例要求 `OUT` 指向全新的专属输出目录，`CARGO_HOME` 指向已准备好的依赖目录。构建前按[工程说明](../../docs/README.md)准备 russh。两次复构使用相同的虚拟路径，实际构建目录可以不同。若构建另有必须保留的编译参数，应合并到同一组参数中并记录。

```bash
(
  set -eu
  umask 022
  export NEXCAB_RELEASE_CHANNEL=dev
  export CARGO_NET_OFFLINE=true
  export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:?}=/cargo"$'\x1f'"--remap-path-prefix=$PWD=/src"
  node scripts/package.js --platform linux --arch x86_64 --out "${OUT:?}"
)
python3 -B tests/release/preflight.py "$OUT/nexcab-0.1.0-linux-x86_64.tar.gz" "$SHA256"
```

`--remap-path-prefix` 用于避免 Rust 程序包含源码或依赖缓存中的个人路径。仍有敏感路径时检查其他构建输入并重新构建。Linux tar 记录生成文件的实际权限，Windows zip 为两个元数据文件写入固定权限。两种包的 `manifest.json` 和 `SHA256SUMS` 均须为 0644。

`SHA256` 从独立可信记录取得。预检复用完整核对中的包检查，仅核对单个 Linux 开发快照及清单内版本，不运行包内程序，也不检查原生验收、复构、Windows、审批及标签。`linux_preflight=true` 仅表示单包通过，`offline_checks` 和 `release_authorized` 始终为假。

## Windows 快照冷构建

在 Windows x64 的独立 x64 MSVC PowerShell 会话运行。首发快照配方使用
`x86_64-pc-windows-msvc`、Rust/Cargo 1.100.0、MSVC 14.44.35207、Windows SDK
10.0.26100.0、Node.js 22.14.0 和 Python 3.12.10。`node`、`python3`、`cl.exe`、
`link.exe`、`tar.exe` 和构建依赖所需的 `cmake` 须在该会话的 `PATH` 中。两轮使用相同的
工具安装、依赖归档与编译环境。进入会话前清除额外的 `CL`、`_CL_`、Cargo 编译器、
目标和编译参数覆盖，并检查源码、祖先目录及 `CARGO_HOME` 没有额外的 Cargo 配置。

选择本机固定 NTFS 卷上的专用构建根，以下配方要求该路径只含 ASCII 字母、数字、
连字符、下划线、点和路径分隔符。在根下提前放置：

- `source.tar`：从冻结树导出且成员位于归档根的源码归档，以及独立记录的归档
  SHA-256 和源树指纹。构建根须在 Git 工作区外，`a` 和 `b` 须为全新目录。
- `russh-0.66.2.crate`：原始 russh 归档，由[准备脚本](../../scripts/prepare-russh.py)
  离线校验并应用项目补丁。
- `rt`：独立的 Rust 1.100.0 MSVC 工具链目录，包含 `bin/rustc.exe`、`bin/cargo.exe`。
- `cargo`：已按 `Cargo.lock` 准备的离线 Cargo 缓存。`upgrade-archives` 放入
  [依赖锁](../../packaging/windows/upgrade-dependencies/lock.json)指定的两个 Koffi tarball。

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
    (& node --version) -ne 'v22.14.0' -or
    (& python3 --version) -ne 'Python 3.12.10') { throw 'Unexpected build tool version' }
if ((& rustc -vV) -notcontains 'host: x86_64-pc-windows-msvc') { throw 'Unexpected Rust host' }

$env:CARGO_HOME = "$buildRoot\cargo"
$env:CARGO_NET_OFFLINE = 'true'
$env:CARGO_BUILD_JOBS = '8'
$env:AWS_LC_SYS_PREBUILT_NASM = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:NEXCAB_RELEASE_CHANNEL = 'dev'
$shortRoot = (& $env:ComSpec /d /c "for %I in ($buildRoot) do @echo %~sI").Trim()
if ($LASTEXITCODE -ne 0 -or !$shortRoot -or !(Test-Path -LiteralPath "$shortRoot\source.tar")) {
    throw 'Could not resolve the short build root'
}
$env:CL = "/experimental:deterministic /pathmap:$buildRoot=C:\build"
if ($shortRoot -ne $buildRoot) { $env:CL += " /pathmap:$shortRoot=C:\build" }

$checkPaths = @'
import sys
import zipfile

archive, *roots = sys.argv[1:]
paths = {
    variant.lower()
    for root in roots
    for variant in (root.replace("\\", "/"), root.replace("/", "\\"))
}
needles = [path.encode(codec) for path in paths for codec in ("ascii", "utf-16le")]
with zipfile.ZipFile(archive) as package:
    for member in ("bin/nexcab.exe", "bin/nexcabd.exe"):
        contents = package.read(member).lower()
        if any(needle in contents for needle in needles):
            raise SystemExit(f"Build path retained in {member}")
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
        & python3 -B scripts/prepare-russh.py --offline
        if ($LASTEXITCODE) { throw 'russh preparation failed' }
        & node scripts/package.js --platform windows --arch x86_64 --out $out --windows-upgrade-archives "$buildRoot\upgrade-archives"
        if ($LASTEXITCODE) { throw 'Windows packaging failed' }
        $archive = Get-ChildItem -LiteralPath $out -Filter 'nexcab-*-windows-x86_64.zip' -File
        if (@($archive).Count -ne 1) { throw 'Expected one Windows package' }
        & node scripts/package.js --verify $archive.FullName --platform windows --arch x86_64
        if ($LASTEXITCODE) { throw 'Windows package verification failed' }
        foreach ($name in 'nexcab', 'nexcabd') {
            $version = & "$env:CARGO_TARGET_DIR\release\$name.exe" --version
            if ($LASTEXITCODE -ne 0 -or @($version).Count -ne 1 -or $version -cne "$name 0.1.0+dev.unknown") {
                throw "Unexpected native version: $name"
            }
            Write-Output "$lane $version"
        }
        $checkPaths | & python3 -B - $archive.FullName $buildRoot $shortRoot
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
`/Brepro`。路径检查直接读取 ZIP 中的两个程序，检查长短构建根的正斜杠和反斜杠
写法，包括 ASCII 字节和 UTF-16LE。PowerShell 5.1 将 Python 源码经标准输入传入，
归档与构建根各自作为参数传递。选择与虚拟前缀 `C:\build` 不相同且互不包含的构建根。

另行保留双轮构建记录，绑定冻结源码归档 SHA-256、树指纹和 `Cargo.lock`，逐轮记录
实际 MSVC/SDK、Rust/Cargo、Node.js、Python、CMake 版本与目标三元组。记录完整构建
命令、`CL`/`_CL_`、按序解码的 `CARGO_ENCODED_RUSTFLAGS` 及影响构建的环境，
包括工具及头文件和库搜索路径、离线设置、并行数、缓存与临时目录及 NASM 设置。
这些来源证明和有效参数不会由打包器自动写全。保留两份原始 ZIP、各自的 `.sha256`
旁车和原生版本输出。`--verify` 检查包与旁车的一致性。完整离线演练依赖独立验收
摘要及受信记录，并按原规则核查包内容。
