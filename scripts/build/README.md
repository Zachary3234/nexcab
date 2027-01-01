# 源码构建与开发打包

源码构建生成 `nexcab` 和 `nexcabd`。日常开发使用默认 `dev` 渠道。优化级别由构建选项单独控制。安装归档的用户操作见[首次部署与安装指南](../../docs/guides/2026-12-24-首次部署与安装指南.md)，受控制品和正式发布见[发布工具说明](../release/README.md)。

## 选择构建入口

从仓库根目录运行 [Bash 入口](../build.sh)或 [PowerShell 入口](../build.ps1)。入口自行定位源码，也接受从其他目录传入的完整脚本路径。

| 用途 | Bash | PowerShell |
| --- | --- | --- |
| 预检 | `bash scripts/build.sh --check` | `.\scripts\build.ps1 -Check` |
| 强制原生 | `bash scripts/build.sh --native` | `.\scripts\build.ps1 -Native` |
| 强制容器 | `bash scripts/build.sh --docker` | `.\scripts\build.ps1 -Docker` |
| 调试构建 | `bash scripts/build.sh --debug` | `.\scripts\build.ps1 -Debug` |
| 构建并打包 | `bash scripts/build.sh --package` | `.\scripts\build.ps1 -Package` |
| 使用已有离线输入 | `bash scripts/build.sh --offline` | `.\scripts\build.ps1 -Offline` |

自动模式先预检原生环境，工具缺失或版本不符时才尝试 Compose。显式选择的环境不可用时退出。预检仅读取环境，容器预检要求镜像已存在。参数错误、缺少打包 npm 依赖、编译或验包失败时处理首个错误。原生与容器选项互斥，调试与打包选项也互斥。

Bash 用 `--target`，PowerShell 用 `-Target`。未指定目标时，原生编译使用所在平台的工具链，Linux 原生打包默认选 musl，Windows 选 MSVC。容器模式下 Bash 默认选 Linux musl，PowerShell 默认选 Windows MSVC。

| 目标 | 入口与运行库 |
| --- | --- |
| `linux-gnu` | Linux 原生。显式打开发包用 `bash scripts/build.sh --native --target linux-gnu --package`。程序可能依赖本机 glibc 和其他共享库。 |
| `linux-musl` | Linux musl 原生工具链或 Compose 的 `linux-musl`。固定打包配方生成静态 PIE，验包同时核对 ELF 解释器和共享库依赖。 |
| `windows-gnu` | Compose 的 `windows-gnu`。用 `bash scripts/build.sh --docker --target windows-gnu --package` 构建 MinGW-w64 开发包，无需微软开发组件。 |
| `windows-msvc` | Windows 原生 MSVC 或 Compose 的 `windows-xwin`。例如在 x64 开发终端运行 `.\scripts\build.ps1 -Native -Crt static -Package`。容器交叉构建须先准备授权组件。 |

仅 MSVC 接受 `--crt static|dynamic` 或 `-Crt static|dynamic`。Windows 原生日常编译默认动态 CRT，原生打包和 xwin 默认静态 CRT。动态包可能需要另装对应 VC 运行库。静态 CRT 也使用 Windows 系统 DLL。普通和延迟 DLL 导入见包内 DEPENDENCIES.md。交叉构建检查 PE 架构、入口和导入，Windows 安装、运行及升级须在 Windows 上验证。

## 原生开发环境

两平台原生入口均要求 x64、Node.js 20 或更新版本、Git、CMake 和可读取 gzip 归档的系统 tar。

| 平台 | 工具和目标 |
| --- | --- |
| Linux GNU | Rust 与 Cargo 1.100.0、C 编译器、`readelf`，目标 `x86_64-unknown-linux-gnu`。 |
| Linux musl | Rust 与 Cargo 1.100.1、C 编译器、`readelf`，目标 `x86_64-unknown-linux-musl`。打包还核对固定的 Alpine、GCC、链接参数和静态库摘要。可直接使用 `linux-musl` 容器取得配方所需环境。 |
| Windows | Rust 与 Cargo 1.100.0，目标 `x86_64-pc-windows-msvc`。从 x64 Visual Studio Developer shell 运行 PowerShell 入口，确认 `cl.exe`、`link.exe`、`dumpbin.exe`、Windows SDK 和 UCRT 可用。没有 NASM 时可为当前会话设置 `$env:AWS_LC_SYS_PREBUILT_NASM = "1"`，使用依赖中的预编译对象。 |

也可调用 [Node.js 构建入口](build.js)，用 `--target <triple>` 选完整三元组。它接受 `--check`、`--debug`、`--offline`，以及打包时的 `--out <dir>`。原生构建核对两程序的架构、依赖和实际 `--version` 输出。

### 依赖与工具链约束

工作区 MSRV 以 [Cargo.toml](../../Cargo.toml) 为准。开发工具版本见 [rust-toolchain.toml](../../rust-toolchain.toml)，各目标的完整工具和链接配方见[构建入口](build.js)及[容器配方](docker/)。各 crate 的 manifest 声明依赖版本和启用特性，[Cargo.lock](../../Cargo.lock)记录解析版本和校验和。构建和测试使用 `--locked`。更新依赖时按[仓库实现约束](../../AGENTS.md#实现约束)核对上游版本、特性、MSRV、锁文件及实际行为差异。

### Node.js 工具依赖

原生只编译两个程序时无需安装 npm 开发依赖。打包、文档检查和相应脚本回归在仓库根目录运行 `npm ci --ignore-scripts --no-audit --no-fund`。直接版本由 [package.json](../../package.json)精确声明，传递版本和完整性由 [package-lock.json](../../package-lock.json)锁定。文档检查的传递依赖 `entities` 要求 Node.js 20.19.0 或更新版本，升级回归的内置 SQLite 要求 22.14 或更新版本。Linux 的 `npm run verify -- --full` 还会在宿主运行构建脚本回归，要求 Node.js 22.15 或更新版本并提供 `module.registerHooks`。推荐使用 [CI](../../.github/workflows/ci.yml)固定的 24.21.0。随包的安装、升级、恢复和卸载由原生程序及平台脚本完成。

### 构建时补丁

[准备脚本](prepare-russh.js)校验官方 russh 0.66.2 原始归档的 SHA-256，再将[限定补丁](../../patches/russh-0.66.2.patch)应用到 `target/russh-patched/` 的源码。补丁处理发送队列取消及 SSH 通道实际 CLOSE 的生命周期。公开接口无法表达这两处内部状态，连接隔离又会增加资源和协调成本。仓库只保存限定补丁，清理 `target/` 后重新准备。升级上游时重新核对接口、补丁范围及两平台相关回归。[SSH 传输模块](../../crates/transport/README.md)说明运行边界。

## 容器环境

准备使用 Linux 容器的 Docker Engine 和 Compose。构建、本地验证及离线验包服务均使用 `linux/amd64`。构建服务首次准备镜像需取得基础镜像与锁定依赖。

```sh
docker compose -f scripts/build/compose.yaml run --rm --build linux-musl --package
docker compose -f scripts/build/compose.yaml run --rm --build windows-gnu --package
```

只编译两个程序时省略 `--package`，已有当前配方的本地镜像时省略 `--build`。配方变更后用 `docker compose -f scripts/build/compose.yaml build <服务>` 刷新对应镜像。

- [linux-musl](docker/linux-musl.Dockerfile) 使用 Alpine、Rust 1.100.1 和 musl 1.2.6。
- [windows-gnu](docker/windows-gnu.Dockerfile) 使用 Debian 13、Rust 1.100.0、MinGW-w64 12.0.0 和 GCC 14.2.0。
- [windows-xwin](docker/windows-xwin.Dockerfile) 使用 LLVM 18 和 cargo-xwin 0.23.1，先准备下节说明的组件。
- `linux-verify` 在 [linux-musl](docker/linux-musl.Dockerfile) 配方上额外准备 Rustfmt、Clippy 和回归所需工具，供本机 Linux 验证回退使用。
- [verify](docker/verify.Dockerfile) 是自动化使用的断网验包镜像，包含 Node.js、`readelf` 和 `llvm-readobj`。

Linux 本机验证所需镜像由 `docker compose -f scripts/build/compose.yaml build linux-verify` 预建。`npm run verify` 的 Rust 阶段在原生预检发现工具不可用时使用该镜像，宿主仍需 Node.js、npm、Git 和所选模式所需的锁定依赖。Windows 的 `--build-only` 沿用 PowerShell 构建规则，MSVC 容器构建需先备齐获准的私有 SDK 与 CRT。

镜像构建上下文只含容器配方和入口。[Compose](compose.yaml)只读挂载源码，将程序与 Cargo、npm 缓存写入 `target/container/<服务>/`，russh 产物仍在 `target/russh-patched/`。归档挂载默认指向 `dist/`。可将 `NEXCAB_DIST_DIR` 设为独立输出目录的绝对路径。直接用 Compose 构建 linked worktree 时，将 `NEXCAB_GIT_COMMON_DIR` 设为 `git rev-parse --path-format=absolute --git-common-dir` 返回的绝对路径。平台入口会自动尝试解析。受控渠道使用干净完整检出。

输出目录须可写且支持硬链接。Linux Bash 入口默认传入调用者的 UID 和 GID，直接用 Compose 可设置 `NEXCAB_UID`、`NEXCAB_GID`，否则使用源码挂载的属主。已有文件的属主不会递归改写。Docker Desktop 须向 Linux 容器共享源码和输出路径。

### Windows 私有 SDK 与 CRT

`windows-xwin` 需要 x64 Windows SDK 10.0.26100 和 VC 14.44 CRT（组件标识 `14.44.17.14`）。微软组件单独取得，适用条款随组件版本而定。首次构建前由有权接受条款的人核对适用许可并明确确认。

| 许可 | 微软提供的查阅地址 |
| --- | --- |
| Visual Studio Build Tools 2022 | `https://visualstudio.microsoft.com/license-terms/vs2022-ga-diagnosticbuildtools/` |
| Windows SDK | `https://learn.microsoft.com/en-us/legal/windows-sdk/license` |
| cargo-xwin 提示的许可 | `https://go.microsoft.com/fwlink/?LinkId=2086102` |

确认适用条款后才传入许可参数。

```sh
docker compose -f scripts/build/compose.yaml run --rm --build windows-xwin --accept-microsoft-license --package
```

等价的 Bash 入口是 `bash scripts/build.sh --docker --target windows-msvc --accept-microsoft-license --package`。Windows 用 `.\scripts\build.ps1 -Docker -AcceptMicrosoftLicense -Package`。首次准备在私有卷里暂存组件，核对完成标记、版本和代表性 x64 头文件与库后启用缓存。只有使用许可参数的在线构建才可下载微软组件，工具镜像构建、预检和离线模式不触发下载。

再次构建使用同一 Docker 引擎和 Compose 项目，默认卷名为 `nexcab_xwin`。新工作区可用独立的 `COMPOSE_PROJECT_NAME` 或 `docker compose -p <项目名>` 管理卷。缓存错误时核对归属，另选项目准备可用副本。Docker 引擎管理员也可访问该卷，清理 `target/` 不会删除它。

已有获准私有缓存时，将 `NEXCAB_XWIN_CACHE` 设为仓库外的绝对路径。须包含 cargo-xwin 生成的 `xwin/DONE`、`xwin/sdk`、`xwin/crt` 和相应 x64 库。显式路径优先且只读挂载，路径无效即报错。两种来源都只把 `xwin/` 复制到编译容器的临时目录。许可参数与外部缓存、预检、离线或 `NEXCAB_NETWORK_MODE=none` 互斥。确保预检和构建期间输入稳定，将私有组件留在授权的构建环境，禁止提交、公开缓存、镜像烘焙或随制品分发。

### 离线准备

先在选定环境备齐工具链、`Cargo.lock` 对应索引和依赖，以及 `target/russh-patched/russh-0.66.2.crate`。每次准备都会核对归档摘要和补丁产物。原生打包需要 npm 依赖，缓存已填充时运行 `npm ci --offline --ignore-scripts --no-audit --no-fund`。

容器还须有对应镜像、服务专用 Cargo 缓存，打包需要服务专用 npm 缓存，xwin 还要私有 SDK。提前完成一次对应环境的联网打包可准备这些依赖。以下以独立目录保留两次归档，离线标志本身也会写入包清单。

```sh
NEXCAB_DIST_DIR="$PWD/dist/offline" bash scripts/build.sh --docker --offline --package
```

xwin 用 Bash 时加 `--target windows-msvc`。在 Windows PowerShell 中为本次会话将 `NEXCAB_DIST_DIR` 设为绝对输出路径，再运行 `.\scripts\build.ps1 -Docker -Offline -Package`。平台入口的 Docker 离线模式同时关闭网络和镜像拉取或重建。直接调用 Compose 时使用本地镜像，禁用构建定义并明确选择断网。以下示例以 xwin 为目标。

```sh
printf 'services:\n  windows-xwin:\n    build: !reset null\n' |
  NEXCAB_NETWORK_MODE=none NEXCAB_DIST_DIR="$PWD/dist/offline" \
    docker compose -f scripts/build/compose.yaml -f - \
    run --rm -T --interactive=false --no-deps --pull never windows-xwin --offline --package
```

单独给构建工具传 `--offline` 只启用其离线依赖选项。缺少归档、依赖、镜像或私有 SDK 时，按报错补齐已校验的对应输入。

本机 `npm run verify -- --offline` 使用相应环境已有的 russh 归档、Cargo 索引和依赖。默认、`--full` 和 `--docs` 还需要已安装的宿主 npm 依赖。Linux 容器验证复用 `target/container/linux-musl/` 下的 Cargo 缓存，默认与 `--full` 也使用其中的 npm 缓存。容器离线时关闭网络，复用预建镜像。可先在同一环境联网跑一次对应模式，以备齐缓存。

## 打包与校验

```sh
npm ci --ignore-scripts --no-audit --no-fund
node scripts/build/build.js --target x86_64-unknown-linux-gnu --package --out dist/local
node scripts/build/package.js --help
```

原生例子使用 Linux GNU。容器打包在一次性文件系统里安装锁定的 npm 依赖。开发版 `--version` 带 `+dev.<sha12>`，工作树有改动时追加 `.dirty`。源码 ZIP 可用于开发构建，没有 Git 来源时显示 `+dev.unknown`。程序默认写入 `target/dev-<sha12>[-dirty][-dynamic]/<triple>/<release 或 debug>/`，也可用 `CARGO_TARGET_DIR` 更改输出根。以日志给出的实际路径为准。

[打包入口](package.js)接受 `--platform linux|windows`、`--arch x86_64`、`--target <triple>`、MSVC 的 `--crt static|dynamic`、`--out <dir>`、`--offline`，以及仅供开发夹具使用的 `--upgrade <descriptor.json>`。正式包从[仓内声明](../lib/upgrade.js)按版本精确取得可升级来源，受控构建拒绝外部描述符。预编译程序只可用在 `dev`，用 `--bin-dir <dir>` 导入同一套两程序，可附带 `--skip-build` 和 `--version <x.y.z>`。原生导入核对两个程序的实际版本，交叉导入只做静态检查，其版本实读字段保留空值。调用时可传入绝对输入和输出路径。

默认归档位于 `dist/<channel>/<triple>/`，动态 MSVC 用 `x86_64-pc-windows-msvc-dynamic`，预编译导入用 `prebuilt-<platform>`。Linux 生成 `nexcab-<版本>-linux-x86_64.tar.gz`，Windows 生成 `nexcab-<版本>-windows-x86_64.zip`。保留同名 `.sha256` 旁车。开发渠道只有原归档和旁车字节均一致时才复用同名输出，重打包时使用独立输出目录。随包素材见[安装维护文件](packaging/)。

将归档和旁车放在同一目录，运行 `node scripts/build/package.js --verify <archive> --platform <linux|windows> --arch x86_64` 校验摘要、文件清单和权限。验包本身不执行归档程序。

### 工作流与受控制品

日常出包在本机或 Docker 中完成，归档留作内部试用和验收。普通 [CI](../../.github/workflows/ci.yml)检查源码和开发运行路径。正式发布由负责人从公开、受保护的 `main` 按[发布说明](../release/README.md)推出与工作区版本一致的稳定标签，[Release 工作流](../../.github/workflows/release.yml)再调用原生打包和离线验包。通过后在 GitHub Releases 发布原包、旁车和两份汇总文件。

`NEXCAB_RELEASE_CHANNEL` 是构建器的渠道输入。受控渠道要求干净完整检出、原生 Linux 静态 musl 和原生 Windows MSVC 静态 CRT，两个程序均需实读版本。Windows 受控工具链固定 MSVC 14.44.35207 和 SDK 10.0.26100.0。可选 RC 用 `X.Y.Z-rc.N`；正式版本由标签工作流在每平台原生构建一次，并由离线容器核对原包与来源。GNU 目标、动态 CRT、Windows 交叉和预编译导入均为开发用途。

## 手工 Cargo 与定向回归

本机源码检查、测试和构建的一键入口使用 `npm run verify`。只验证两个开发程序的构建时使用 `npm run verify -- --build-only`。各平台选择及实际覆盖见[一键验证](../../tests/README.md#一键验证)。

直接调用 Cargo 前先完成 russh 准备。常规 Cargo 构建从仓库根目录生成 `target/debug/` 下的程序。离线时两个命令均可加 `--offline`。

```sh
node scripts/build/prepare-russh.js
cargo build --workspace --locked
```

Windows 原生归档回归需要当前源码的静态 CRT 调试程序。在 x64 开发终端运行 `.\scripts\build.ps1 -Native -Crt static -Debug`，把 `CARGO_TARGET_DIR` 设为构建日志中 `debug` 的上一层，再运行 `npm run test-archives`。其他定向回归和 Rust 白名单见[测试入口](../../tests/README.md#定向回归)。

### 本机源码试用

分别运行 `nexcab --version` 和 `nexcabd --version` 核对本次构建。从两个同用户终端试用前，确认当前用户没有运行其他 NexCab 实例。从仓库根准备全新的试用 home，按[运行配置](../../crates/daemon/README.md)在其中的 `config.toml` 设置 `[daemon]` 和 `listen = ["127.0.0.1"]`，确认节点和网关端口空闲。Linux 两端使用同一非空 `XDG_RUNTIME_DIR`，管理套接字完整路径上限为 107 字节。

| 平台 | 终端一 | 终端二 |
| --- | --- | --- |
| Linux | `./target/debug/nexcabd --home "$PWD/target/trial-home"` | `./target/debug/nexcab status` |
| Windows | `.\target\debug\nexcabd.exe --home "$PWD\target\trial-home"` | `.\target\debug\nexcab.exe status` |

按默认网关端口时，看到 `daemon: running` 后访问 `http://127.0.0.1:5080/api/directory`。在终端一按 Ctrl+C 停止。其他命令见 [CLI 用法](../../crates/cli/README.md)。
