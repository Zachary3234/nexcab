# nexcab-cli

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`，文档整理时 main HEAD `9a34deccf0b3ba54e59c94aeb289e0f670c613c4`（2026-12-14）。Linux 实际测试通过；Windows 目标仅编译链接，真机运行未验证。

## 职责与边界

`nexcab-cli` 生成按需启动的命令行可执行文件 `nexcab`，负责命令解析、读取服务 TOML 文件、调用本机管理客户端并呈现结果。它通过本机管理 IPC 与常驻进程 `nexcabd` 通信，不是网络客户端，也不直接访问 SQLite、服务文件（除读取待导入文件）或 HTTP 网关。

当前实现的命令覆盖 CAB-006 状态查询与 CAB-007 本机服务注册；CAB-008 的 HTTP 网关监听地址来自 `nexcabd` 的启动日志与 `config.toml`，CLI 不提供网关配置/端口命令。节点入网、对端关系、目录同步、健康查询、TCP 端口映射等能力属于后续任务，尚未提供对应命令。

## 主要公开接口与二进制入口

二进制名：`nexcab`；`--version` 输出 `nexcab 0.1.0`（与 workspace 版本一致）。

```text
Usage: nexcab status
       nexcab service add <FILE>
       nexcab service update <FILE>
       nexcab service remove <GROUP>
       nexcab service enable <GROUP>
       nexcab service disable <GROUP>
       nexcab service show <GROUP>
       nexcab service list
       nexcab reload
       nexcab --version
       nexcab --help
```

```sh
# Print the CLI version without connecting to the daemon.
cargo run --bin nexcab -- --version

# Query the running daemon over the default local admin endpoint.
cargo run --bin nexcab -- status

# Import a service group from a file whose stem becomes the group id ("web").
cargo run --bin nexcab -- service add services/web.toml

# Replace, remove, enable, disable, show, list, or reload service groups.
cargo run --bin nexcab -- service update services/web.toml
cargo run --bin nexcab -- service show web
cargo run --bin nexcab -- service list
cargo run --bin nexcab -- reload
```

`service add`/`update` 的 `<FILE>` 必须是文件名以 `.toml` 结尾的 TOML 文件，组 ID 取文件名去掉 `.toml`；CLI 只读取文件内容并发送给守护进程，全部解析、校验、冲突检查与持久化由 `nexcabd` 完成。`service show <GROUP>` 与 `service list` 输出当前快照版本和组/条目字段。输出格式与错误码见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。

常见状态输出：

```text
daemon: running
software_version: 0.1.0
node_id: <64 lowercase hex characters>
schema_version: 1
```

变更类命令输出：

```text
snapshot_version: <n>
notification: enqueued|queue_full|receiver_closed
```

## 退出码

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 2 | 用法错误（未知命令/子命令、缺少/多余参数、服务文件名不是 `.toml` 等） |
| 3 | 守护进程未启动（管理端点无人监听） |
| 4 | 管理协议版本不兼容（major 不符或服务端返回 `incompatible_version`） |
| 5 | 管理请求失败（端点解析失败、连接被拒、服务端错误响应、文件读取失败、帧/编解码错误、响应类型不符） |

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/main.rs`](src/main.rs) | 唯一实现文件：`parse_args`/`parse_service_args` 解析命令，`main` 映射版本/帮助/用法错误，`connect` 解析默认用户管理端点并连接，`run_command` 分派状态与全部服务命令，`run_service_file` 读取 TOML，`print_*` 输出，`report_error` 按错误类型映射退出码 |
| [`tests/status_cli.rs`](tests/status_cli.rs) | 11 项 Unix 集成测试（均启动 `nexcab` 子进程）：1 项真实 `AdminServer` 状态往返；6 项用 `UnixListener` 模拟协议响应/断连；3 项无服务或端点不可用（无监听、残留 socket、缺 `XDG_RUNTIME_DIR`）；1 项纯参数/帮助/版本输出 |
| [`tests/service_cli.rs`](tests/service_cli.rs) | 4 项 Unix 集成测试（均启动 `nexcab` 子进程）：3 项真实 `AdminServer` + `ServiceRegistry`（服务 CRUD/reload、`response_too_large`/`reload_required`、超长错误回退）；1 项纯参数/用法错误且不连接服务端 |
| [`Cargo.toml`](Cargo.toml) | 二进制目标 `nexcab`；依赖 `nexcab-client`、`nexcab-platform`、`nexcab-protocol`；开发依赖 `nexcab-daemon`、`tempfile 3.27` |

实现细节：

- 命令解析基于 `OsString`；`service add/update` 在建立任何连接前先校验文件后缀与 UTF-8 文件名。
- 连接前先通过 `AdminEndpoint::default_for_user()` 解析当前用户管理端点（Linux `$XDG_RUNTIME_DIR/nexcab/admin.sock`，Windows `\\.\pipe\nexcab-admin-<USERNAME>`）；CLI 不接受自定义端点或 `--home` 参数。
- `service add/update` 读取文件失败归类为退出码 5 并在 stderr 输出 `admin request failed: failed to read service file ...`。
- 错误输出统一以 `nexcab:` 开头；用法错误同时打印 USAGE 到 stderr。
- 输出没有 JSON/机器可读模式，字段顺序固定为 `snapshot_version` 后接组/条目行；`service list` 按快照排序（group_id、entry_id 升序）。

## 上下游依赖关系

- **依赖**：`nexcab-client`（`AdminClient`、`AdminError`）、`nexcab-platform`（`AdminEndpoint`、`IpcError`）、`nexcab-protocol`（`DaemonStatus`、服务视图类型）。开发依赖 `nexcab-daemon` 与 `tempfile`。
- **上游调用方**：无（可执行文件，由用户或真实进程测试 `crates/daemon/tests/gateway_daemon_e2e.rs` 等调用）。
- **不依赖**：`nexcab-gateway`、`nexcab-transport`、`nexcab-core`（生产依赖中均不包含）。CLI 不直接调用网关 HTTP 数据面，也不管理 `nexcabd` 进程生命周期。

## 已实现功能

- `--version`（输出 `nexcab 0.1.0`）与 `--help`/`-h`。
- `status` 查询守护进程状态四行输出。
- `service add|update|remove|enable|disable|show|list` 与 `reload` 全部管理命令。
- 文件读取、组 ID 从 `.toml` 文件名推导、TOML 内容经管理帧发送。
- 成功/用法/未启动/版本不兼容/请求失败五类退出码映射与 stderr 诊断。
- Unix 上通过 15 项 `nexcab` 子进程集成测试验证（4 项经真实 `AdminServer`，6 项用模拟响应测试协议错误分类，3 项覆盖无服务/端点不可用，2 项纯参数测试不连接服务端）。

## 部分实现 / 原型 / 未实现项

- 仅提供本机管理命令；没有 `nexcab init`、身份显示、关系管理（CAB-009）、`hello`/对端状态（CAB-010/011）、目录查询（除服务列表视图外）、健康检查（CAB-013）、TCP 端口命令（CAB-016）或网关端口/监听配置命令。
- 不提供 `--home` 或端点覆盖选项；`nexcabd --home` 仅改变守护进程 home，CLI 仍使用当前用户默认管理端点（测试通过设置 `XDG_RUNTIME_DIR` 控制端点）。
- 集成测试文件均以 `#![cfg(unix)]` 标注，在 Windows 目标仅编译链接、测试为空；Windows 真机 CLI 行为未验证。
- 无机器可读输出格式（如 JSON）、无交互式 shell、无批量导入命令。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-cli --locked
```

- 集成测试 15 项（`status_cli` 11 + `service_cli` 4），全部为 Unix 条件测试，均启动真实 `nexcab` 子进程；按服务端条件区分：
  - **真实 `AdminServer` 4 项**：`status_cli` 1 项（绑定 `AdminServer::bind` 并连续服务两次完整状态往返）、`service_cli` 3 项（`AdminServer::bind_with_services` + `ServiceRegistry`，覆盖 add/update/remove/enable/disable/show/list/reload 与输出、`response_too_large`/`reload_required`、超长错误回退与无副作用）；
  - **模拟协议响应 6 项**（均在 `status_cli`）：使用 `UnixListener` 伪造服务端响应，覆盖 `incompatible_version` 错误响应、响应信封 major 不符、服务端 `internal` 错误、连接关闭无响应、畸形响应帧、意外响应类型（`Pong`）；这些用例不经过真实 `AdminServer`；
  - **无服务/端点不可用 3 项**（均在 `status_cli`）：无守护进程监听、残留旧 socket 文件、缺少 `XDG_RUNTIME_DIR` 导致端点解析失败（退出码 3 或 5）；
  - **纯参数/用法测试 2 项**（均在连接服务端前结束，不访问守护进程）：`status_cli` 1 项中 `--version`/`--help` 成功返回退出码 0，缺参、未知命令/选项、多余参数等用法错误返回退出码 2；`service_cli` 1 项（12 组缺少参数、未知子命令、非 `.toml` 扩展名）均为用法错误，返回退出码 2。
- 真实进程端到端覆盖也出现在 `nexcab-daemon` 的 `gateway_daemon_e2e`（9 项，Unix），其中调用真实 `nexcab` 完成 add/update/remove/list/show/status 及 H1/H2 场景。
- Linux：CAB-008 基线 `4404bd2` 上全部通过（workspace 316/316，见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 目标：仅编译链接通过；Unix 测试在 Windows 为空测试，Windows 真机运行未验证。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证。

## 已知限制

- 依赖默认用户管理端点；`XDG_RUNTIME_DIR` 缺失时 `nexcab status` 以退出码 5 报端点解析失败（不是退出码 3）。
- 服务 TOML 通过单个 64 KiB 管理帧传输；超大文件会因帧上限或服务端校验失败（输出可能为 `response_too_large` 等错误码）。
- 服务文件路径必须是 UTF-8 文件名且以 `.toml` 结尾；否则直接按用法错误退出 2，不连接守护进程。
- 未提供重试/超时选项；连接/读写阻塞行为由平台 IPC 决定。
- 不读取或管理守护进程日志/配置文件；不启动或停止 `nexcabd`。

## 相关文档

- [工作区总览](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- CAB-006 实施报告（本机工作记录，不随仓库发布）
- CAB-007 实施报告（本机工作记录，不随仓库发布）
- CAB-008 实施报告（本机工作记录，不随仓库发布）
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
