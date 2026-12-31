# NexCab

NexCab 让你在一台电脑上访问可信局域网内设备共享的服务。网页应用通过同一个本机 HTTP 地址访问，远端数据库等 TCP 服务通过本机端口连接。

## 功能与规划

下列功能对应当前源码。从 GitHub Releases 下载的首版 0.1.0 可按[快速开始](#快速开始)试用。命令以与安装包配套的客户端帮助为准。

### 当前源码支持的功能

- HTTP 网关按路径访问本机和远端 Web 服务，支持 WebSocket 和 HTTPS 上游。
- 用邀请连接节点并选择要共享的服务。用 `nexcab nodes` 查看节点，用 `nexcab services` 按节点查看 HTTP 和 TCP 访问地址。
- Linux 和 Windows x86_64 支持离线安装。可主动检查新版本、下载并核验发行包，也可完全离线预检、升级和恢复。卸载保留数据。

### 规划中的功能

- 图形界面管理节点、服务和连接。
- 复用 HTTP 上游连接。HTTP/2 和 gRPC 属于远期方向。

## 快速开始

从项目的 GitHub Releases 取得已发布的离线包，按[安装指南](docs/guides/2026-12-24-首次部署与安装指南.md#离线分发包)使用独立可信渠道提供的 SHA-256 核对后解压。离线包无需 Node.js、npm、Python 或 Rust。以下命令在解压目录运行。开始前确认当前用户没有运行其他 NexCab 实例，且下方命令指定的试用数据目录尚不存在。试用数据存放在用户目录下，清理解压目录时会保留。

**Linux** 在普通用户终端运行。两个终端都使用相同的非空 `XDG_RUNTIME_DIR`，完整管理套接字路径最多 107 字节。

```sh
./bin/nexcabd --home "$HOME/nexcab-trial"
```

**Windows** 在本机 PowerShell 控制台运行。

```powershell
.\bin\nexcabd.exe --home "$env:USERPROFILE\nexcab-trial"
```

打开 `http://127.0.0.1:5080/api/directory`，全新实例的服务列表为空。网关默认只在回环地址提供明文 HTTP，节点默认在所有网络接口监听 TCP 5022。请在可信网络中运行。

保持守护进程运行。在同一用户的另一个终端进入同一解压目录，按[服务文件示例](crates/daemon/README.md#服务文件示例)准备 `web.toml`，运行对应平台的命令再刷新目录。同名组会整组替换。首版和后继构建均可按下方命令导入根层服务组。

```sh
./bin/nexcab service add web.toml
```

```powershell
.\bin\nexcab.exe service add web.toml
```

管理命令连接当前用户的守护进程。试用结束后在第一个终端按 Ctrl+C。重启试用实例时，向 `nexcabd` 传入同一个 `--home`。

运行 `nexcab --help` 或 `nexcab node --help`、`nexcab service --help`、`nexcab update --help` 查看帮助。以下示例中的 `nexcab` 可按平台替换为上面的客户端路径。[命令行用法](crates/cli/README.md)

## 访问已加入的节点

运行 `nexcab nodes`。假设目标节点 ID 以 `a3f8c` 开头，已共享 Web 路径 `/demo/` 和 TCP 服务 `mysql`。以下命令把 `nas` 设为该节点的本机别名，再查询节点和 TCP 映射。首版和当前源码都支持这些命令。

```sh
nexcab node alias a3f8c nas
nexcab nodes nas
nexcab services nas:mysql
```

在本机网关访问 `/node:nas/api/demo/`。数据库客户端连接查询结果中的本机映射端口。使用 HTTP 的 TCP 服务可在浏览器访问 `/node:nas/tcp/mysql` 跳转。发生节点引用歧义时使用完整 ID。[网关路径规则](docs/api/2026-12-14-本机HTTP网关协议.md#路径映射契约)

### 后继构建的服务管理

当前源码的客户端与守护进程可通过管理协议 1.1 显示本机和远端的 HTTP 与 TCP 地址。离线缓存标有 `(cached)`，不可用地址标有 `(unavailable)`。[服务查询](crates/cli/README.md#服务管理)

```sh
nexcab service list --node nas
nexcab services --entry nas:mysql
```

新版 CLI 可用 `nexcab service set nas:mysql --port 55000` 指定本机映射端口。这项写操作兼容管理协议 1.0，可由新版 CLI 对首版守护进程执行。具备[分层服务目录](docs/guides/2026-12-24-首次部署与安装指南.md#后继构建的分层服务文件)的构建可在导入时指定完整组路径。

## 维护与诊断

支持在线获取的安装可用 `nexcab update --check` 检查本平台的稳定版。下载和升级分开执行，详见[检查和下载发行包](docs/guides/2026-12-24-升级迁移与恢复指南.md#检查和下载发行包)。使用首版的用户先手动取得目标包。

[状态与日志](docs/guides/2026-12-24-首次部署与安装指南.md#状态与诊断) · [卸载与数据保留](docs/guides/2026-12-24-首次部署与安装指南.md#卸载与保留) · [离线升级与隔离恢复](docs/guides/2026-12-24-升级迁移与恢复指南.md) · [远程目录版本倒退](docs/guides/2026-12-17-远程目录版本倒退诊断与恢复.md)

## 使用限制

- 首发面向 Linux 和 Windows x86_64，macOS 尚无支持。数据目录使用本机私有卷，SQLite WAL 的伴生文件须与主库一起保留。首发选择全新数据目录。
- 停止 TCP 映射后，同一端口可能暂时无法重新绑定。撤销授权后重新加入会自动分配端口，需要固定端口时请重新指定。
- 系统服务安装、Windows SCM 登录、重启后的行为、长时间稳定性和性能仍须按候选核验。Windows 另有历史测试失败待复验。[平台验证边界](tests/README.md#平台与模拟边界)

## 从源码构建

在仓库根目录运行 `bash scripts/build.sh --native`，Windows 用 `.\scripts\build.ps1 -Native`。只有 Docker 和 Compose 时，可运行以下命令。

```sh
docker compose -f scripts/build/compose.yaml run --rm --build linux-musl
docker compose -f scripts/build/compose.yaml run --rm --build windows-gnu
```

Windows MSVC 交叉构建先核对[微软组件许可](scripts/build/README.md#windows-私有-sdk-与-crt)。其他参数与试用步骤见[构建指南](scripts/build/README.md)和[本机源码试用](scripts/build/README.md#本机源码试用)。

## 开发者入口

[工程文档](docs/README.md) · [开发指引](AGENTS.md) · [测试与平台验收](tests/README.md) · [版本策略](docs/protocols/2026-12-24-版本策略.md) · [发布维护](scripts/release/README.md)

## 许可证

NexCab 自有代码采用 [MIT 许可证](LICENSE)。第三方组件保留各自的许可与署名。 [仓库第三方声明](scripts/build/packaging/THIRD-PARTY-NOTICES.txt) · 离线包内的 DEPENDENCIES.md
