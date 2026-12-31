# NexCab

NexCab 让你在自己的电脑上访问可信局域网里其他设备共享的服务。你可以用同一个本机地址打开不同服务器上的网页应用，也可以让数据库客户端连接本机端口，访问远端数据库。

## 功能与规划

### 已支持的功能

| 功能 | 你可以做什么 |
| --- | --- |
| HTTP 网关 | 按路径访问本机和远端的 Web 服务。支持 WebSocket，连接 HTTPS 服务时使用系统信任的证书。 |
| 服务共享 | 邀请其他设备加入，选择要共享的服务。用 `nexcab nodes` 查看节点、别名和连接状态。 |
| TCP 端口映射 | 通过 SSH 把远端服务转发到本机，自动分配端口或手动指定。用 `nexcab services` 查看服务组和映射。 |
| 安装与维护 | 离线安装，用已校验目标包中的 `nexcab update` 预检、升级或恢复备份。卸载时默认保留身份、配置和数据。 |

### 规划中的功能

- 用图形界面管理设备、服务和连接。
- 复用 HTTP 上游连接，减少重复建立连接的开销。
- HTTP/2 和 gRPC 属于远期方向，详见[开发计划](docs/development/2026-12-14-NexCab开发计划.md#开发计划)。

## 快速开始

按[安装指南](docs/deployment/2026-12-24-首次部署与安装指南.md#离线分发包)用独立可信渠道提供的 SHA-256 校验离线包，再解压。使用离线包无需安装 Node.js、npm、Python 或 Rust 工具链。只有源码时，请看[从源码构建](#从源码构建)。

**请在可信网络中试用。** 网关默认只监听本机，使用明文 HTTP。局域网访问和令牌认证需分别开启。节点默认在所有网络接口监听 TCP `5022`。

如需更换端口，请在 [`config.toml`](crates/daemon/README.md#配置示例) 中设置 `daemon.port` 或 `daemon.gateway`。监听端口和 `tcp_pool` 的两个端点都必须在 `1–65535` 内。省略字段即可使用默认值，填 `0` 会导致启动失败。

以下示例使用独立的试用目录。先确认当前用户没有运行其他 NexCab 实例，试用目录 `nexcab-trial` 尚不存在。在解压目录运行对应命令。

**Linux**（使用普通用户终端，确保 `XDG_RUNTIME_DIR` 非空并符合[路径长度限制](docs/deployment/2026-12-24-首次部署与安装指南.md#首次启动与前台服务切换)）

```sh
./bin/nexcabd --home "$HOME/nexcab-trial"
```

在 Linux 上，直接运行 `nexcabd` 和安装服务默认共用 `~/.nexcab` 下的身份、配置和数据。可用 `NEXCAB_HOME` 指定其他目录，服务会沿用安装时选定的目录。

**Windows**（在本机 PowerShell 控制台运行）

```powershell
.\bin\nexcabd.exe --home "$env:LOCALAPPDATA\nexcab-trial"
```

Windows 上若要让前台和服务共用数据，可在安装和启动前将 `NEXCAB_HOME` 设为同一绝对路径，并省略显式目录参数。两者的[默认目录](docs/deployment/2026-12-24-首次部署与安装指南.md)不同。

在浏览器打开 `http://127.0.0.1:5080/api/directory`。全新目录首次启动时，`services` 列表应为空。

保持守护进程运行。要添加第一个服务，在另一个终端按[配置示例](crates/daemon/README.md#服务文件示例)准备一份 `web.toml`。用解压目录 `bin` 下的 `nexcab` 执行 `nexcab service add web.toml`，再刷新目录。**同名文件会整组替换已有服务组**。试用结束后，回到第一个终端按 Ctrl+C 停止。

维护独立安装时，使用已验证目标包解压目录中 `bin` 下的 CLI 执行 `nexcab update`。先用 `--status` 查看状态，或加 `--dry-run` 做升级预检。首发 v0.1.0 尚无正式后继版本。

运行 `nexcab` 查看命令概览，用 `nexcab node --help`、`nexcab service --help` 和 `nexcab update --help` 查看分组用法。

[命令行用法](crates/cli/README.md) · [网关路径规则](docs/api/2026-12-14-本机HTTP网关协议.md#路径映射契约) · [升级、迁移与恢复](docs/deployment/2026-12-24-升级迁移与恢复指南.md)

## 访问已加入的节点

运行 `nexcab nodes` 查看节点 ID、显示名和状态。假设你要访问的节点 ID 以 `a3f8c` 开头，已经共享了 HTTP 路径 `/demo/` 和 TCP 服务 `mysql`，可以给它起一个只在本机生效的别名。

```sh
nexcab node alias a3f8c fe9
nexcab nodes fe9
nexcab services fe9:mysql
```

| 用途 | 本机 | 指定节点 |
| --- | --- | --- |
| HTTP 或 WebSocket | `/api/demo/` | `/node:fe9/api/demo/` |
| TCP 浏览器跳转 | `/tcp/mysql` | `/node:fe9/tcp/mysql` |
| 服务目录 | `/api/directory` | `/node:fe9/api/directory` 为预留路径，暂不可用 |

将路径接在 `http://127.0.0.1:5080` 后即可访问。数据库客户端直接连接 `nexcab services fe9:mysql` 显示的本机映射端口。浏览器跳转只适用于使用 HTTP 的 TCP 服务。

命令和网关都接受完整节点 ID、4 至 63 位小写十六进制 ID 前缀、显示名或本地别名。`fe9` 在这里是别名。匹配到多个节点时请使用完整 ID。用 `nexcab node alias fe9 --clear` 清除别名，节点关系和端口映射保持不变。

## 使用限制

- 首发面向 Linux 和 Windows x86_64，macOS 尚未验证。
- 请把数据目录放在本机私有卷。首发数据库使用 SQLite WAL。开发期旧库不能直接使用，出现异常退出时请保留数据库和旁边的日志文件，参阅[恢复指南](docs/deployment/2026-12-24-升级迁移与恢复指南.md)。
- 停止 TCP 映射后，同一端口可能暂时无法重新绑定。撤销节点授权后再加入会自动分配端口，如有需要请重新指定。
- 新存储方案的双平台验证尚未完成。系统服务安装、Windows 服务账户登录和重启后的行为仍待手动核验。Windows 有一项历史测试失败尚未复验，长时间稳定性和完整性能测试也尚未完成。

## 从源码构建

在源码根目录选择一种方式即可。默认构建开发版 `nexcab` 和 `nexcabd`，构建日志会打印两个程序的路径。

| 已有条件 | 操作 | 输出 |
| --- | --- | --- |
| 本机有开发工具链 | Linux 用 `bash scripts/build.sh --native`，Windows PowerShell 用 `.\scripts\build.ps1 -Native` | `target/` 下当前目标的程序 |
| 用 Docker 和 Compose 构建 Linux x86_64 | `docker compose -f scripts/build/compose.yaml run --rm --build linux-musl` | `target/container/linux-musl/` 下的静态程序 |
| 用 Docker 和 Compose 构建 Windows GNU x86_64 | `docker compose -f scripts/build/compose.yaml run --rm --build windows-gnu`，无需微软开发组件 | `target/container/windows-gnu/` 下的两个 EXE |
| 用 Docker 和 Compose 构建 Windows MSVC x86_64 | 先阅读[微软组件许可和首次构建步骤](docs/development/2026-12-30-源码构建与自动打包.md#windows-私有-sdk-与-crt)。首次下载后可在本机复用缓存 | `target/container/windows-xwin/` 下的两个 EXE |
| 仓库已启用 GitHub Actions | 在 **Actions → Package** 选择 `dev`，填入所选分支的完整提交 SHA 和工作区版本 | 本次运行的 **Artifacts** 中提供双平台开发包和摘要 |

解压源码 ZIP 后也能用 Docker 构建开发版。容器内已包含编译工具，宿主无需安装 Rust 或 Node.js。需要安装包时，在服务名后加 `--package`，归档写入 `dist/<渠道>/<目标>/`。Windows 两种交叉构建均供开发使用。正式包采用 Linux 静态 musl 和 Windows 原生 MSVC 静态 CRT。其他选项见[构建指南](docs/development/2026-12-30-源码构建与自动打包.md)。

## 开发者入口

[源码构建与自动打包](docs/development/2026-12-30-源码构建与自动打包.md) · [开发工具链](docs/development/2026-12-19-依赖与工具链选型.md#本机源码试用) · [源码组织](docs/development/2026-12-17-源码组织与维护建议.md) · [双平台验收矩阵](docs/development/2026-12-14-双平台验收矩阵.md) · [版本与发布规则](docs/development/2026-12-24-版本与发布规则.md)

## 许可证

NexCab 自有代码采用 [MIT 许可证](LICENSE)。第三方组件保留各自的许可和署名。可查看 [Rust 依赖与 russh 补丁声明](scripts/build/packaging/THIRD-PARTY-NOTICES.txt)。离线安装包在 DEPENDENCIES.md 中附带对应文本。
