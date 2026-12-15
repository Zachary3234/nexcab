# nexcab-daemon

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`；CAB-008-WIN Windows 验证修订（2026-12-15）新增 Windows 身份目录/密钥受保护 DACL 与复用前校验；CAB-008-WIN-STOP 新增 Windows 控制台信号优雅停止与可取消命名管道服务端 I/O。Linux 实际测试通过；Windows Server 2022 原生构建与真机验证见 CAB-008-WIN/CAB-008-WIN-STOP 报告，命名管道、身份 ACL 与常驻 `CTRL_BREAK_EVENT`/`CTRL_C_EVENT` 停止已实测。
>
> 注：验收矩阵中的 **H1、H2 是用例编号，不是 HTTP/2 协议**；本 crate 承载的网关仅支持 HTTP/1.0 与 HTTP/1.1，HTTP/2.0 请求返回 505。

## 职责与边界

`nexcab-daemon` 生成唯一常驻进程 `nexcabd`，并暴露 daemon 库供真实进程测试与后续任务使用。CAB-008 已验收范围内，它负责组装并管理：

- **本机运行时**：home 目录解析与私有目录布局、`config.toml` 占位/解析（`[gateway] listen`）、append-only 日志与 PEM 脱敏、本机身份（Ed25519 `identity/node_key`）加载/首次创建、SQLite 打开与版本化迁移（schema v1）、服务配置加载与通知队列；
- **管理面**：本机管理端点绑定、管理协议 1.1 服务端（`ping`/`status`/服务注册/`reload`）、64 KiB 响应统一出口与超长错误短消息回退、Unix 中断感知的管理连接包装；
- **服务注册表**：`services/<group_id>.toml` 严格解析与校验、串行提交、原子文件持久化、不可变路由快照发布与有界通知；
- **本机 HTTP 网关接入**：`RegistryRouteSource` 消费路由快照、专用线程运行 `GatewayServer`/`GatewayListener`、启动握手（真实监听地址）、统一停止协调器与分阶段关闭预算；
- **错误与停止收尾**：启动失败与运行失败共用 `finalize_daemon`，单次 join 网关线程，校验任务归零/预算超限，按序释放管理端点、SQLite 与日志并决定退出码。

边界之外：节点入网/关系（CAB-009）、`hello` 协商（CAB-010）、对端状态机与重连（CAB-011）、远程目录同步（CAB-012）、健康探测（CAB-013）、跨节点调用与撤销宽限期（CAB-014/015）、TCP 自动端口映射（CAB-016～018）、安装/升级/发布（CAB-020+）均未实现。管理协议消息类型与节点消息编解码在 `nexcab-protocol`，HTTP 数据面在 `nexcab-gateway`，SSH 传输原型在 `nexcab-transport`。

## 二进制入口与用法

```text
Usage: nexcabd [--home <path>]
       nexcabd --version
       nexcabd --help

Options:
  --home <path>  Override the runtime home directory (NEXCAB_HOME also applies)
  --version      Print the software version and exit
  --help         Print this help and exit
```

- `--version` 输出 `nexcabd 0.1.0`（与 workspace 版本一致）；参数错误退出码 2。
- 无参数启动常驻守护进程：初始化运行时 → 绑定本机管理端点 → 启动网关线程并绑定回环监听 → 写并刷新启动日志 → 服务管理连接；Unix 上收到 SIGINT/SIGTERM、Windows 控制台模式下收到 `CTRL_BREAK_EVENT` 或 `CTRL_C_EVENT` 后执行分阶段关闭。
- **Windows 使用与兼容性变化（CAB-008-WIN-STOP）**：`nexcabd.exe` 必须附加到控制台后启动并监听控制台事件（SSH 等无控制台会话需先创建控制台，例如 `AllocConsole` 或由控制台驱动程序启动）。**没有控制台时启动会输出明确诊断并以非零退出码（1）退出**，不再以无信号方式常驻；这是本轮明确的兼容性变化。收到 `CTRL_BREAK_EVENT`（可由 `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 子进程PID)` 定向下发）或 `CTRL_C_EVENT` 后，进程执行与 Unix 相同的停止协调、预算和资源回收，正常收尾退出 0；启动就绪分界前观察到停止属于启动取消，会清理已取得资源并退出 1；重复事件保持单 T0、单次收尾，收尾中的后续事件仍由控制台处理器确认且不会强制终止进程。
- 未提供 `nexcabd` 运行中配置热加载命令；服务文件需通过 `nexcab reload` 或启停/更新操作生效，网关监听地址在启动时读取 `config.toml`。

### 运行目录布局

home 解析优先级：`--home <path>` > 环境变量 `NEXCAB_HOME` > 平台默认（Unix `$HOME/.nexcab`，Windows `%USERPROFILE%\.nexcab`）。布局（由 `nexcab-platform::HomeLayout` 定义并在 `DaemonRuntime::initialize_in` 中准备）：

| 路径 | 用途 |
|---|---|
| `config.toml` | 静态配置；不存在时创建占位文件，永不覆盖既有文件 |
| `identity/node_key` | Ed25519 节点私钥（OpenSSH PEM，Unix 权限 `0600`，目录 `0700`；Windows 身份目录以受保护仅属主 DACL 创建，密钥临时文件显式指定用户属主和 DACL，提交后不撤销，复用由同一文件句柄检查并读取） |
| `services/<group_id>.toml` | 本机服务组定义（唯一权威来源） |
| `data/nexcab.sqlite` | SQLite 动态状态库（当前 schema v1，仅 `directory_snapshots` 表） |
| `logs/nexcabd.log` | 运行日志（单行 `<unix-seconds> <LEVEL> <message>`，PEM 块替换为 `[redacted]`） |
| `cache/` | 可重建缓存目录（当前无生产写入方） |

### 配置示例

```toml
[gateway]
listen = "127.0.0.1:8787"
```

`[gateway]` 表（或内联 `gateway = { ... }`）仅允许 `listen` 字段；`listen` 必须是数值回环 `IP:port`（`127.0.0.0/8`、`[::1]`，允许端口 `0` 请求临时端口）。缺省、空占位文件、含未知根键或其他表的历史自定义配置保持兼容并忽略未知根键；`[gateway]` 内未知字段、非字符串、通配/非回环地址、主机名、非法端口或坏 TOML 在绑定前拒绝并使启动失败退出 1。

### 服务文件示例

`services/web.toml`（组 ID 取文件名去掉 `.toml`）：

```toml
name = "Web"
visibility = "local"
enabled = true

[[entries]]
id = "api"
name = "Web API"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/v1"
```

字段与校验规则：

- 组字段：可选 `name`（默认 `group_id`）、`visibility`（`local`/`shared`，默认 `local`）、`enabled`（默认 `true`）、可选 `health_check`、必需 `entries`（至少一项）。
- 条目字段：必需 `id`（节点内全局唯一）、`endpoint_type`（`http_path`/`tcp_port`）、`upstream`；`http_path` 必需 `endpoint`；`tcp_port` 禁止 `endpoint` 与 `auth`；可选 `name`、`visibility`、`auth`、`health_check`。
- 未知字段、重复字段、类型错误、非法组 ID、路径/上游错误拒绝为 `invalid_service`；条目 ID 重复、HTTP 端点重叠（跨组、含禁用组）、组 ID 大小写碰撞拒绝为 `service_conflict`。
- 每个服务组一个文件；`.tmp` 等非 `.toml` 文件加载时忽略；`<group_id>.toml` 文件名必须满足跨平台规则（≤255 字节总名、ASCII 字母数字开头、仅字母数字 `-_.`、不以 `.` 结尾、非 Windows 保留设备名首段）。

### 管理命令示例

在 `nexcabd` 使用当前用户默认管理端点运行时：

```sh
cargo run --bin nexcabd -- --home /path/to/home

# Query the running daemon over the local admin endpoint.
cargo run --bin nexcab -- status

# Import the service group from services/web.toml.
cargo run --bin nexcab -- service add services/web.toml
```

管理命令、输出格式与退出码由 `nexcab-cli` 提供，协议与语义见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。

### 启动日志与发现

启动完成后日志包含并刷新：

```text
gateway listening: http://<actual-addr> pid=<pid>
admin endpoint listening: <endpoint>
```

实际端口通过该日志行发现（支持 `listen` 端口 `0`）；`nexcab status` 输出四行状态（`daemon: running`、`software_version`、`node_id`、`schema_version`）。停止时按序写入诊断：

```text
gateway shutdown budget: ...
gateway shutdown sequence: ...
shutdown: admin endpoint released
shutdown: closing storage and log
```

## 主要公开接口

### 管理面

| 接口/模块 | 说明 |
|---|---|
| `admin::AdminServer` | `bind(endpoint, status)`（无服务注册表时服务请求返回 `internal`）、`bind_with_services(endpoint, status, services)`、`endpoint()`、`status()`、`serve_one()`、`serve_connection(&mut S)`、Unix `accept_timeout(timeout)`、Windows `accept_cancelable(should_stop, poll_interval)` |
| `admin::OVERSIZED_ERROR_FALLBACK_MESSAGE` | 固定短 ASCII 文本 `message omitted: exceeds management frame limit` |
| `admin::ServeError` | `Ipc`、`Frame`、`Encode`、`ResponseTooLarge { length }`；`is_shutdown_cancelled()` 区分停止取消，`is_fatal_ipc()` 标记必须上报告警的等待/取消/回收异常 |
| `protocol::admin` 服务行为 | 同 major 协商较小 minor；1.0 客户端保留 `ping`/`status`；未知/畸形请求返回 `unsupported_request`；错误响应超限保留协议版本与错误码并回退短消息；成功响应先按真实编码测量，≤64 KiB 才写出 |
| `app::run_daemon(home: Option<PathBuf>) -> ExitCode` | `nexcabd` 二进制与测试驱动共用的完整启动/服务/停止流程；`cfg(test)` 下包含生产核心路径的故障注入钩子（仅库测试构建，生产二进制无隐藏开关） |

### 服务注册与快照

| 接口/模块 | 说明 |
|---|---|
| `services::ServiceRegistry` | `open(services_dir, queue_capacity)` 加载初始快照（版本 0）；`add_group`、`update_group`、`remove_group`、`set_enabled`、`reload`；`current_snapshot()`、`snapshot_version()`、`services_dir()` |
| `services::RouteChangeConsumer` | `try_recv()`、`sync_latest(&registry)`；消费提示并比较版本、忽略旧版本，溢出或首次读取后调用 `sync_latest` 恢复最新快照 |
| `services` 导出 | `CommitOutcome { snapshot_version, notification }`、`NotificationOutcome`（`enqueued`/`queue_full`/`receiver_closed`）、`RouteChangeKind`、`RouteChangeNotification`、`ServiceError`、`DEFAULT_NOTIFICATION_QUEUE_CAPACITY = 32` |
| `services::config` | `parse_service_group(group_id, content)`、`render_enabled_update(group_id, content, enabled)`（保留 TOML 注释/格式） |
| `services/view.rs`（内部模块） | 服务视图转换与提交前 `service_list`/`service_show` 全候选响应 64 KiB 预校验 |

### 网关接入与生命周期

| 接口/模块 | 说明 |
|---|---|
| `gateway::RegistryRouteSource` | 实现 `nexcab_gateway::SnapshotProvider`；`new(registry, consumer)`、`registry()`、`has_consumer()`、`cached_snapshot()`、`refresh()`；首次读取 `sync_latest`，后续消费提示恢复 `queue_full`，接收端缺失/关闭时直读 `registry.current_snapshot()` |
| `gateway::GatewayService` | `spawn(listen_addr, routes, coordinator)` 启动专用 `nexcab-gateway` tokio 线程并绑定监听、`wait_ready(timeout)` 返回实际 `SocketAddr`、`join_thread()` 返回 `GatewayThreadResult { outcome, startup_error, panicked, runtime_dropped_at }`、`coordinator()`、`is_finished()`、Startup 超时 `GATEWAY_STARTUP_TIMEOUT = 10s` |
| `config` | `DEFAULT_GATEWAY_LISTEN = 127.0.0.1:8787`、`DaemonConfig { gateway_listen }`、`load_config(path)`、`parse_config(content)`、`ConfigError` |
| `runtime::DaemonRuntime` | `initialize(explicit_home)`、`initialize_in(home)`、`home()`、`identity()`、`node_id()`、`schema_version()`、`config()`、`gateway_listen()`、`status()`、`log_info`/`log_warn`/`log_error`/`*_flush`、`store`/`store_mut`、`services()`、`gateway_routes()`、`is_shutdown()`、`shutdown()`；Drop 兜底清理 |
| `identity::Identity` | `load_or_create(identity_dir)`、`node_id()`、`created()`、`keypair()`；首次写入采用不覆盖的原子创建（并发初始化时后到者加载已有身份）；损坏/不安全/非普通文件拒绝而非重新生成 |
| `logging::Logger` | `open`、`info`/`warn`/`error`/`log`、`flush`、`close`；`redact_secrets`、`sanitize_log_message`；`REDACTED_PLACEHOLDER` |
| `directory_store::DirectoryStore` | `open`、`schema_version`、`close`、`replace_snapshot(&DirectoryUpdate)`、`load_snapshot(node_id)`、`load_all()`、`remove_snapshot(node_id)`；读取时校验编码消息类型与行元数据一致性 |
| `storage` | `SCHEMA_VERSION = 1`、`Migration`/`MigrationContract`、`MIGRATIONS`、`open_database`、`schema_version`、`migrate`；连接前置检查（外键启用、无活动事务、无附加库、无临时 schema）、v1 `directory_snapshots` 结构契约校验（三种已批准表模板与列/索引/语句核对） |
| `shutdown_stream::ShutdownAwareStream` | 包装管理连接字节流，在每次读/写尝试前（含 `Interrupted`/`WouldBlock` 重试）检查共享停止/失败/线程退出状态；`WaitableStream` 抽象供测试驱动 |

### 关闭与退出码

- 启动失败（home/配置/日志/身份/存储/服务加载/管理端点/网关绑定/握手/日志刷新失败，以及 Windows 无控制台/控制台处理器注册失败）统一清理本次自有资源、保留既有数据并退出 1；参数错误退出 2；`--version`/`--help` 退出 0。
- 启动取消以最终停止检查为分界（两次启动日志刷新且最终检查通过之后才算就绪）：分界前观察到停止时清理已取得资源、记录 `startup cancelled at stage=<stage>` 并退出 1；分界后正常信号且自然排空、无失败位、预算内退出 0。真实失败位优先并保持非零退出；重复停止不重设 T0，只做一次收尾。
- 运行期正常信号（Unix SIGINT/SIGTERM；Windows 控制台 `CTRL_BREAK_EVENT`/`CTRL_C_EVENT`）且自然排空、无失败位、预算内退出 0；网关监听/线程失败、panic、任务中止、排空或收齐超限、管理 IPC 等待/取消/回收异常、日志/清理失败退出 1。
- 共享绝对期限：排空 `D = min(G + 100ms, T0 + 120ms)`，任务收齐诊断截止 `T0 + 120ms`，线程目标 `T0 + 160ms`，总释放 `T0 + 200ms`；`std::time::Instant` 严格大于比较，恰好到点不算超限。
- 收尾顺序：发布停止/失败 → 单次 join 网关线程 → 核对任务归零与各预算 → 写 `gateway shutdown budget:`/`gateway shutdown sequence:` → 释放管理端点并写 `shutdown: admin endpoint released` → `runtime.shutdown()` 写 `shutdown: closing storage and log` 并关闭 SQLite/日志。总释放超限发生在日志关闭之后时按既有约定写 stderr。
- Unix 管理 accept 使用 10 ms 轮询并处理 `EINTR`；管理连接经 `ShutdownAwareStream` 在阻塞残帧读/写时可被停止或网关线程退出唤醒，无需新管理流量。
- Windows 控制台处理器在初始化前注册（只写入进程静态原子并返回 TRUE，其他事件返回 FALSE；同时清除 `CREATE_NEW_PROCESS_GROUP` 继承的 CTRL+C 忽略标志）；管理服务端使用按操作独立事件的 overlapped 命名管道流，按 10 ms 轮询停止谓词，停止时对指定操作调用 `CancelIoEx` 并核实最终结果；普通客户端断连只影响当前连接（含连接后立即断开的 `ERROR_NO_DATA`），等待/取消/回收真实故障会传至协调器并使退出码为 1；取消流关闭服务端句柄时不调用阻塞的 `FlushFileBuffers`/`DisconnectNamedPipe`，已写响应在停止后仍可由正常客户端完整读回。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/main.rs`](src/main.rs) | `nexcabd` 参数解析（`--home`、`--version`、`--help`）并委托 `app::run_daemon` |
| [`src/app.rs`](src/app.rs) | 启动顺序、管理端点绑定、网关线程握手、管理服务循环、信号处理、统一资源收尾与退出码判定；含 R04 组合子进程测试 2 项 |
| [`src/lib.rs`](src/lib.rs) | daemon 库模块导出 |
| [`src/admin.rs`](src/admin.rs) | `AdminServer`、请求分派、服务视图响应、64 KiB 统一响应出口与超短错误回退，含 13 项单元测试 |
| [`src/config.rs`](src/config.rs) | `config.toml` 解析与 `[gateway] listen` 校验（未知根键兼容、gateway 未知键拒绝），含 3 项单元测试 |
| [`src/runtime.rs`](src/runtime.rs) | `DaemonRuntime` 初始化顺序（布局→配置→日志→身份→存储→服务）与 `shutdown` 清理顺序 |
| [`src/identity.rs`](src/identity.rs) | Ed25519 身份密钥加载/创建、Unix 权限位与 Windows DACL 校验（经 `windows_acl::verify_key` 按句柄校验和无覆盖重命名，发布者关闭前遇共享冲突最多重试 2 秒，超时报 IdentityBusy）、`Debug` 脱敏 |
| [`src/logging.rs`](src/logging.rs) | 追加日志、PEM 块脱敏、单行化清洗 |
| [`src/atomic_file.rs`](src/atomic_file.rs) | 同目录短临时文件 + `sync_all` + 硬链接（新建）/rename（替换）原子写入；Unix 目录同步尽力而为 |
| [`src/storage.rs`](src/storage.rs) | SQLite 连接设置、版本化迁移引擎、v1 schema 契约校验，含 2 项单元测试 |
| [`src/directory_store.rs`](src/directory_store.rs) | `directory_snapshots` 表的目录快照读写与消息/元数据一致性校验 |
| [`src/services/mod.rs`](src/services/mod.rs) | 服务模块导出与 `ServiceError` |
| [`src/services/config.rs`](src/services/config.rs) | TOML 严格解析、`render_enabled_update`，含 7 项单元测试 |
| [`src/services/registry.rs`](src/services/registry.rs) | `ServiceRegistry` 串行提交、候选快照校验、原子持久化、不可变快照发布、有界通知队列，含 5 项单元测试 |
| [`src/services/view.rs`](src/services/view.rs) | 管理视图转换与提交前查询响应 64 KiB 预校验，含 3 项单元测试 |
| [`src/gateway.rs`](src/gateway.rs) | `RegistryRouteSource`、`GatewayService` 专用线程、启动握手、`ThreadExitGuard`、受控 panic 捕获、`GatewayThreadResult`，含 3 项单元测试 |
| [`src/shutdown_stream.rs`](src/shutdown_stream.rs) | 中断感知管理流包装，含 5 项单元测试 |
| [`tests/`](tests) | 12 个集成测试文件，覆盖管理 IPC、服务注册、身份、运行时生命周期、SQLite 迁移、目录存储、关闭资源、网关服务与真实进程 E2E（计数见下） |
| [`Cargo.toml`](Cargo.toml) | 依赖 `nexcab-core`、`nexcab-gateway`、`nexcab-platform`、`nexcab-protocol`、`nexcab-transport`、`rusqlite 0.37`（`bundled`）、`tokio 1.54`（`rt`/`net`/`sync`/`time`）、`toml_edit 0.22.27`（`default-features = false`，`parse`/`display`）；Unix `libc 0.2`；开发依赖 `nexcab-client`、`tempfile 3.27`、tokio 扩展特性 |

## 上下游依赖关系

- **依赖**：
  - `nexcab-core`：服务领域校验、`RouteSnapshot`、路由匹配；
  - `nexcab-platform`：home 布局、IPC 监听/流、Unix 非阻塞等待；
  - `nexcab-protocol`：管理协议 1.1、管理帧、节点消息与目录快照编解码；
  - `nexcab-transport`：`NodeKeypair` 身份密钥编码与 node_id 派生；
  - `nexcab-gateway`：HTTP 数据面、`GatewayListener`/`GatewayServer`、`StopCoordinator`；
  - 外部依赖：`rusqlite`（bundled SQLite）、`tokio`、`toml_edit`、Unix `libc`。
- **上游调用方**：`nexcab` CLI 连接其管理端点；`nexcab-client` 被 daemon 开发测试使用；真实进程测试由本 crate 集成测试驱动。
- **不依赖**：`nexcab-cli`（生产依赖中没有 CLI，避免循环）。与 `nexcab-transport` 目前仅使用密钥类型，尚未启动节点间监听/拨号。

## 已实现功能

- CAB-005 运行时初始化：home 解析/私有目录布局、`config.toml` 占位与校验、日志、身份加载/首次创建、SQLite 打开与迁移、`services/` 加载与路由源创建；启动失败清理自有资源并保留既有数据。
- CAB-006 管理面：本机端点绑定、管理协议 1.1 请求分派（`ping`/`status`）、未知/畸形/版本不兼容错误响应、单连接多请求、64 KiB 响应出口与错误短消息回退。
- CAB-007 服务注册：严格 TOML 导入、组/条目/上游/健康检查校验、组 ID 跨平台规则、提交锁串行化、候选完整快照校验（含 `service_list`/`service_show` 真实编码 ≤64 KiB 预校验）、原子文件持久化、版本推进、不可变快照发布、有界通知队列（容量 32）、`reload_required` 外部修改检测、`reload` 全量校验、重启恢复（版本从 0 重新计数）。
- CAB-004/CAB-005 SQLite 持久化基础：`directory_snapshots` 表、目录快照事务替换/读取/删除、schema v1 契约校验与版本化迁移。
- CAB-008 网关接入：`RegistryRouteSource` 快照消费与通知恢复；`[gateway] listen` 配置；专用线程启动握手与真实地址日志发现；真实进程默认/自定义/IPv6/端口 0 启动；端口占用、管理端点冲突、非法配置、日志打开失败的失败清理；SIGINT/SIGTERM 分阶段关闭、在途排空/有界中止、任务归零与日志偏序；阻塞管理残帧与网关线程 panic 的同生产核心子进程场景；`nexcab` CLI 真实 E2E。
- 身份与日志安全：Ed25519 密钥不覆盖首次创建、Unix 权限位校验、Windows 身份目录/密钥受保护 DACL 与复用前校验（不可信或无法判定则拒绝启动，不静默替换身份）、`Debug` 不含私钥、日志 PEM 脱敏与单行化。
- 生命周期注入回归：`StopCoordinator` 共享 T0/首因/失败位/并发首次停止、期限算术与到点边界、线程展开守卫、`cfg(test)` panic 捕获、ready 接收端丢失、阻塞残帧唤醒、异步 join 分类与最终收齐超限诊断。

## 部分实现 / 原型 / 未实现项

- **节点侧能力未实现**：没有 invite/link/unlink 持久化与有向关系（CAB-009）、`hello` 会话与能力协商（CAB-010）、对端地址状态机/重连（CAB-011）、远程目录缓存/下发/拉取（CAB-012）、健康探测与过期（CAB-013）、`service.invoke`/`/api/node:` 跨节点转发（CAB-014）、撤销宽限期与在途调用跟踪（CAB-015）、TCP 自动端口映射与监听转发（CAB-016～018）。
- **SQLite 当前只有 schema v1 `directory_snapshots`**；关系、远程目录缓存、TCP 端口表等后续表尚未迁移。
- **网关范围**：`nexcabd` 仅绑定回环明文 HTTP/1.0/1.1 监听；无 TLS、HTTP/2、WebSocket/Upgrade、健康状态拦截、代理认证或压缩变换；`/api/node:` 返回 501、`/api/directory/{node_ref}` 返回 404；不按请求做 SQLite 查询（转发只读快照）。
- **通知队列**：`enqueued` 仅表示提示进入有界队列，不承诺逐条消费；当前生产消费方是 `RegistryRouteSource`，其他模块尚未接入；`queue_full`/`receiver_closed` 不阻塞提交、不回滚。
- **Windows**：控制台信号驱动的优雅停止已实现并在 Windows Server 2022 原生验证（CAB-008-WIN-STOP）；无控制台启动明确报错并非零退出，需附加控制台运行；关闭窗口/注销/关机事件不提供优雅停止保证；部分 Unix 专属集成测试在 Windows 为空测试，管理/停止矩阵由原生探针覆盖；Windows 目录/密钥 DACL 校验对已存在的宽权限对象只拒绝不修复，`SYSTEM`/`Administrators` 视为可信受托人。
- **故障注入边界**：真实 OS accept 错误注入、真实进程阻塞残帧+线程 panic 端到端（生产核心组合已有 `cfg(test)` 子进程测试，非真实 OS 故障注入）、OS 线程创建失败、tokio runtime 构建失败、绑定握手后日志刷新失败、真实墙钟延迟/超限注入、真实双顺序竞态、人为永久阻塞同步 I/O/DNS/日志/SQLite/join、panic=abort/双 panic/强杀不保证优雅退出。
- **持久性边界**：文件安装是提交点，安装后进程在回复前退出可能已生效但未回复；临时清理与 Unix 目录同步尽力而为、错误忽略，Windows 无目录同步；未实测断电原子性；外部直接编辑文件不自动热加载，`enable/disable`、`update`、`remove` 检测目标文件外部变化并返回 `reload_required`，不锁外部编辑器；快照版本为进程内序号，重启归零；文件安装/读取存在固有竞态。
- 不包含安装、升级、回滚、服务化（systemd/Windows service）或发布部署逻辑（CAB-020+）；无发布/部署授权。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-daemon --locked

# Focused real-process suites (Unix).
cargo test -p nexcab-daemon --locked --test gateway_daemon_e2e -- --test-threads=1
cargo test -p nexcab-daemon --locked --test admin_daemon_e2e -- --test-threads=1
```

测试计数（CAB-008 基线 `4404bd2`）：

- 库单元测试 **43 项**：`admin.rs` 13、`app.rs` 2、`config.rs` 3、`gateway.rs` 3、`services/config.rs` 7、`services/registry.rs` 5、`services/view.rs` 3、`shutdown_stream.rs` 5、`storage.rs` 2。
- 集成测试 **131 项**：`admin_daemon_e2e` 16、`admin_ipc` 23、`admin_ipc_local` 2、`admin_services` 5、`directory_store` 7、`gateway_daemon_e2e` 9、`gateway_service` 4、`identity` 9、`runtime_lifecycle` 8、`service_registry` 21、`shutdown_resources` 1、`storage_migrations` 26。
- 本 crate 合计 **174 项**；workspace 合计 **316/316**（其余：core 16、protocol 40、platform 10、transport 17、gateway 44、cli 15、client 0）。
- Linux（`Linux 7.0.0-48-generic x86_64`、`rustc/cargo 1.100.0`）：CAB-008 实现基线 `4404bd2` 上 `fmt`、`check`、`clippy -D warnings`、`test`、`build` 五项退出 0、316/316 通过；项目负责人独立 R05 复跑 100/100，独立 QA 真实进程 25/25（16+9），同实现 Linux 五项 316/316（见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 目标（`x86_64-pc-windows-gnu`、容器 `nexcab-win-cross:local`、离线）：`cargo build` 与 `cargo test --no-run` 退出 0，八个包与 27 个测试程序 + 2 个产品程序（`nexcab.exe`、`nexcabd.exe`）编译链接通过；CAB-008 交叉编译轮未运行真机，CAB-008-WIN 在 092bcf6 独立原生测试 237 项，Linux 316 项为复用开发日志，`gateway_daemon_e2e`/`admin_daemon_e2e` 等 Unix 测试在 Windows 为空测试。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证；`rust-version = "1.85"` 为声明值。

## 已知限制

- **平台缺口**：Windows 优雅停止已由 CAB-008-WIN-STOP 补齐并原生验证；GitHub CI 实际执行、最低 Rust 1.85 实跑未完成；Windows 真机运行、命名管道 ACL（属主往返/非属主拒绝，错误码 5）与身份目录/密钥 DACL 已在 CAB-008-WIN 取证；Windows 定时器粒度可能使网关观察延迟接近 15 ms 系统节拍，仍满足既有绝对预算。
- **文件系统与路径**：短 `TMPDIR`/107 字节 Unix socket 路径限制、断电/目录同步未验证、外部编辑与文件安装竞态未锁、临时 `.tmp` 残留不导入、Windows 无目录同步。
- **HTTP 网关边界**：本机默认回环 `127.0.0.1:8787`（可配数值回环/端口 0）、仅明文 HTTP/1.0/1.1；无 TLS/HTTP2/WebSocket/Upgrade/健康拦截/远程目录/跨节点路由/TCP 转发/吞吐或长稳测量。
- **生命周期与资源**：阻塞的同步 I/O、DNS、日志、SQLite 操作或 join 可能超出关闭预算；不承诺 panic=abort/双 panic/强杀下优雅退出；排空截止后未完成任务会被 abort（记录诊断且退出 1），不保证其副作用回滚。
- **认证与信任**：管理面仅依赖本机 IPC 用户边界，无管理令牌；节点身份私钥以 OpenSSH PEM 明文存储，依赖文件/目录权限（Unix `0600`/`0700`；Windows 身份目录受保护仅属主 DACL，`SYSTEM`/`Administrators` 可信）；无节点间会话/授权实现。
- **配置与通知**：`config.toml` 仅解析 `[gateway] listen`，未知根键被忽略且不回写；服务配置无自动热加载；通知为有界尽力提示；快照版本重启归零，不代表跨节点目录同步版本。
- **服务边界**：本地服务不写 SQLite；`health_check` 仅解析不探测；`tcp_port` 可登记但无监听/转发；单帧 64 KiB 限制约束服务 TOML 与查询响应大小；超长错误诊断仅保留错误码与固定短消息。

## 相关文档

- [工作区总览](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [NexCab 开发计划](../../docs/development/2026-12-14-NexCab开发计划.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
- CAB-008 实施报告（本机工作记录，不随仓库发布）
- [CAB-008 监听契约](../../docs/architecture/2026-12-14-CAB-008-监听契约草案.md)
- [CAB-008 停止与线程退出协调方案](../../docs/architecture/2026-12-14-CAB-008-停止与线程退出协调方案.md)
- CAB-008 R05 复审（本机工作记录，不随仓库发布）
- CAB-008 独立 QA（本机工作记录，不随仓库发布）
- [运行目录与声明式服务配置决策](../../.agents/notes/decisions/2026-12-14-运行目录与声明式服务配置.md)
- [服务注册提交与通知语义决策](../../.agents/notes/decisions/2026-12-14-服务注册提交与通知语义.md)
- [HTTP 网关路径与映射契约](../../.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)
- [Windows 管理管道权限决策](../../.agents/notes/decisions/2026-12-14-Windows管理管道权限.md)
