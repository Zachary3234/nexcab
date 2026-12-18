# nexcab-cli

阶段编号来自[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。

## 职责与边界

`nexcab-cli` 生成按需启动的命令行可执行文件 `nexcab`，负责命令解析、读取服务 TOML 文件、调用本机管理客户端并呈现结果。它通过本机管理 IPC 与常驻进程 `nexcabd` 通信，不是网络客户端，也不直接访问 SQLite、服务文件（除读取待导入文件）或 HTTP 网关。

当前实现的命令覆盖状态查询、本机服务注册、CAB-009 节点邀请/入网/撤销（`invite`/`link`/`unlink`）以及只读节点诊断（`node list`/`node show`：节点在线状态与归类离线原因）；HTTP 网关监听地址来自 `nexcabd` 启动日志与 `config.toml`，CLI 不提供网关配置/端口命令。目录同步/健康查询/TCP 端口映射等能力属于后续任务。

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
       nexcab invite --mode <outbound|mutual> [--ttl <SECONDS>]
       nexcab link <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
       nexcab unlink <PEER> [--direction <outbound|inbound>]
       nexcab node list
       nexcab node show <PEER>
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
schema_version: 2
```

变更类命令输出：

```text
snapshot_version: <n>
notification: enqueued|queue_full|receiver_closed
```

只读节点诊断输出（管理协议 1.3）：

```text
# nexcab node list，按 node_id 升序，每个有效入网节点一行（空列表输出为空，退出码 0）
node: <64 hex> name=<name|-> state=<online|connecting|offline|unavailable> offline_reason=<reason|->

# nexcab node show <PEER>
node_id: <64 hex>
name: <name|->
state: <online|connecting|offline|unavailable>
offline_reason: <reason|->
```

- 仅列出仍存在至少一条有效（`active`）入网关系的节点；未入网、已撤销或未知节点在 `node show` 返回 `node_not_found`（退出码 5）。
- `<PEER>` 必须是完整 64 位小写 hex node id；格式非法由守护进程返回 `invalid_node_request`（退出码 5）。别名/短 ID 不在本版范围。
- 状态取值：`online`（存在 Ready 会话）、`connecting`（拨号/握手进行中）、`offline`（附归类原因）、`unavailable`（该节点尚无已发布连接状态，例如无连接 worker）。`online`/`connecting`/`unavailable` 时 `offline_reason` 恒为 `-`，重连恢复在线后不保留旧原因。
- 归类离线原因：`stopped`、`passive_only`、`no_active_grant`、`missing_address`、`missing_credential`、`dial_failed`、`handshake_failed`、`credential_rejected`、`protocol_incompatible`、`heartbeat_expired`、`session_closed`。
- 输出脱敏：只包含 node id、已有安全显示名、状态与归类原因；不输出关系方向、地址、pin、密钥、令牌或原始错误文本。
- 错误输出按错误码固定（不打印服务端 `message`，保留退出码 5）：`node not found (node_not_found)`、`invalid node request (invalid_node_request)`、`node diagnostics are not supported by the daemon (unsupported_request)`、`node list response exceeds management frame limit (response_too_large)`，其余服务端错误统一 `node diagnostics are unavailable (<code>)`；未启动（3）/版本不兼容（4）沿用既有映射。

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
| [`tests/status_cli.rs`](tests/status_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：真实 `AdminServer` 状态往返；用 `UnixListener` 模拟协议响应/断连；无服务或端点不可用（无监听、残留 socket、缺 `XDG_RUNTIME_DIR`）；纯参数/帮助/版本输出 |
| [`tests/node_cli.rs`](tests/node_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：模拟管理响应覆盖 `invite`/`link`/`unlink` 与 `node list`/`node show` 的输出、空列表、`node_not_found`/旧 daemon 拒绝的退出码 5 与用法错误退出码 2 |
| [`tests/service_cli.rs`](tests/service_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：真实 `AdminServer` + `ServiceRegistry`（服务 CRUD/reload、`response_too_large`/`reload_required`、超长错误回退）；纯参数/用法错误且不连接服务端 |
| [`Cargo.toml`](Cargo.toml) | 二进制目标 `nexcab`；依赖 `nexcab-client`、`nexcab-platform`、`nexcab-protocol`；开发依赖 `nexcab-daemon`、`tempfile 3.27` |

实现细节：

- 命令解析基于 `OsString`；`service add/update` 在建立任何连接前先校验文件后缀与 UTF-8 文件名。
- 连接前先通过 `AdminEndpoint::default_for_user()` 解析当前用户管理端点（Linux `$XDG_RUNTIME_DIR/nexcab/admin.sock`，Windows `\\.\pipe\nexcab-admin-<USERNAME>`）；CLI 不接受自定义端点或 `--home` 参数。
- `service add/update` 读取文件失败归类为退出码 5 并在 stderr 输出 `admin request failed: failed to read service file ...`。
- 错误输出统一以 `nexcab:` 开头；用法错误同时打印 USAGE 到 stderr。
- 输出没有 JSON/机器可读模式，字段顺序固定为 `snapshot_version` 后接组/条目行；`service list` 按快照排序（group_id、entry_id 升序）；`node list` 按 node_id 升序，`node show` 固定四行。

## 上下游依赖关系

- **依赖**：`nexcab-client`（`AdminClient`、`AdminError`）、`nexcab-platform`（`AdminEndpoint`、`IpcError`）、`nexcab-protocol`（`DaemonStatus`、服务与节点视图类型）。开发依赖 `nexcab-daemon` 与 `tempfile`。
- **上游调用方**：无（可执行文件，由用户或真实进程测试 `crates/daemon/tests/gateway_daemon_e2e.rs` 等调用）。
- **不依赖**：`nexcab-gateway`、`nexcab-transport`、`nexcab-core`（生产依赖中均不包含）。CLI 不直接调用网关 HTTP 数据面，也不管理 `nexcabd` 进程生命周期。

## 已实现功能

- `--version`（输出 `nexcab 0.1.0`）与 `--help`/`-h`。
- `status` 查询守护进程状态四行输出；`invite` 输出 token/mode/expires_at/issuer；`link` 输出 operation_id/mode/state 与逐边 grant；`unlink` 逐行输出被撤销 relation；`node list`/`node show` 输出只读节点诊断（node id、已有安全名称、在线状态与归类离线原因），错误按错误码固定输出、不回显服务端消息。
- `service add|update|remove|enable|disable|show|list` 与 `reload` 全部管理命令。
- 文件读取、组 ID 从 `.toml` 文件名推导、TOML 内容经管理帧发送。
- 成功/用法/未启动/版本不兼容/请求失败五类退出码映射与 stderr 诊断。

## 部分实现 / 原型 / 未实现项

- 仅提供本机管理命令；没有 `nexcab init`、身份显示、`hello` 原始状态、目录查询（除服务列表视图外）、健康检查（CAB-013）、TCP 端口命令（CAB-016）或网关端口/监听配置命令。节点诊断仅支持完整 node id，不含别名/短 ID（P3-02）与节点增删改。
- 不提供 `--home` 或端点覆盖选项；`nexcabd --home` 仅改变守护进程 home，CLI 仍使用当前用户默认管理端点（测试通过设置 `XDG_RUNTIME_DIR` 控制端点）。
- 无机器可读输出格式（如 JSON）、无交互式 shell、无批量导入命令。

## 测试

`cargo test --locked -p nexcab-cli`

## 已知限制

- 依赖默认用户管理端点；`XDG_RUNTIME_DIR` 缺失时 `nexcab status` 以退出码 5 报端点解析失败（不是退出码 3）。
- 服务 TOML 通过单个 64 KiB 管理帧传输；超大文件会因帧上限或服务端校验失败（输出可能为 `response_too_large` 等错误码）。
- 服务文件路径必须是 UTF-8 文件名且以 `.toml` 结尾；否则直接按用法错误退出 2，不连接守护进程。
- 未提供重试/超时选项；连接/读写阻塞行为由平台 IPC 决定。
- 不读取或管理守护进程日志/配置文件；不启动或停止 `nexcabd`。

## 相关文档

- [快速开始](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
