# nexcab-gateway

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`，文档整理时 main HEAD `9a34deccf0b3ba54e59c94aeb289e0f670c613c4`（2026-12-14）。Linux 实际测试通过；Windows 目标仅编译链接，真机运行未验证。
>
> 注：验收矩阵中的 **H1、H2 是用例编号，不是 HTTP/2 协议**。本 crate 不支持 HTTP/2；HTTP/2.0 请求按协议版本错误返回 505。

## 职责与边界

`nexcab-gateway` 实现 CAB-008 的本机 HTTP/1.1 网关数据面：

- `mapping`：从原始请求目标解析路径/查询、剥离 `/api` 公开前缀、精确/前缀路由匹配、上游 URI 映射、保留路径分类与本地目录 JSON 生成；
- `server`：`GatewayServer`/`GatewayListener`、HTTP/1.1 与 HTTP/1.0 解析、流式双向转发、全双工上传与响应、背压、取消释放、错误分类、资源预算与可控停止/收尾；
- `lifecycle`：进程级停止协调器 `StopCoordinator`、首因与共享绝对期限、失败位与完成时刻评估。

边界之外：

- 只读取 `SnapshotProvider` 返回的不可变 `RouteSnapshot`；**不访问 SQLite、服务 TOML 文件或 `ServiceRegistry`**，路由源适配器 `RegistryRouteSource` 在 `nexcab-daemon::gateway`；
- 不包含节点的传输层（`nexcab-transport`）或跨节点路由（CAB-014）：`/api/node:` 保留并返回 501；
- 不包含远程目录（CAB-012）：`/api/directory/{node_ref}` 返回 404；
- 不按健康状态拦截（CAB-013）、不实现撤销宽限期（CAB-015）、不实现 TCP 监听/转发或端口分配（CAB-016）；
- 仅明文 `http://` 上游；不支持 TLS、WebSocket/Upgrade（返回 502）、代理认证或压缩变换。

## 适用场景与调用方式

`nexcab-gateway` 是库 crate，不生成可执行文件。典型使用方式：

- 由 `nexcabd` 在专用 tokio 线程中创建 `GatewayServer` 与 `GatewayListener`，绑定回环地址（默认 `127.0.0.1:8787`，`config.toml` 的 `[gateway] listen` 可配置），通过 `RegistryRouteSource` 读取当前路由快照；
- 测试或嵌入场景可实现 `SnapshotProvider` 提供固定 `RouteSnapshot`，使用 `GatewayServer::new`/`with_limits` 与 `serve_listener`/`serve_listener_with_policy`/`serve_connection`；
- 需要纯映射判断时直接调用 `route_request`/`classify_public_path`。

```rust
use nexcab_core::RouteSnapshot;
use nexcab_gateway::{GatewayResolution, route_request};

// Empty snapshot still serves the reserved local directory control route.
let snapshot = RouteSnapshot::build(1, Vec::new()).expect("valid snapshot");
match route_request(&snapshot, "GET", "/api/directory") {
    GatewayResolution::LocalDirectory { json } => assert!(json.contains("\"snapshot_version\":1")),
    other => panic!("unexpected resolution: {other:?}"),
}
```

请求路径与映射示例（公开请求以 `/api` 开头）：

| endpoint（服务路径） | 上游 | 公开请求 | 发往上游的目标 |
|---|---|---|---|
| 精确 `/ollama/v1/models` | `http://127.0.0.1:8080/v1/` | `GET /api/ollama/v1/models?k=1&k=2` | `/v1/?k=1&k=2` |
| 精确 `/ollama/v1/models` | `127.0.0.1:8080`（无路径） | `GET /api/ollama/v1/models?k=1` | `/ollama/v1/models?k=1` |
| 前缀 `/ollama/` | `127.0.0.1:8080`（无路径） | `GET /api/ollama/v1/models?k=1&k=2` | `/ollama/v1/models?k=1&k=2` |
| 前缀 `/ollama/` | `http://127.0.0.1:8080/` | `GET /api/ollama/v1/models?k=1&k=2` | `/v1/models?k=1&k=2` |
| 前缀 `/ollama/v1/` | `http://127.0.0.1:8080/v1/` | `GET /api/ollama/v1/models?k=1&k=2` | `/v1/models?k=1&k=2` |

前缀映射按 `P + suffix` 逐字拼接、不自动补/删斜杠；查询串原样追加；路径不做百分号解码或点段归一。完整契约见[本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)。

## 主要公开接口

### `mapping`

| 接口 | 说明 |
|---|---|
| `GATEWAY_PREFIX` / `RESERVED_DIRECTORY_PUBLIC` / `RESERVED_NODE_PUBLIC_PREFIX` | `/api`、`/api/directory`、`/api/node:` |
| `parse_request_target(target)` | 校验 origin-form 目标并拆分原始 path 与 query；拒绝片段、空白/控制字符与非法路径 |
| `classify_public_path(path)` | `OutsideGateway`、`LocalDirectory`、`DirectoryNotFound`、`NodeReserved`、`Service(&str)`；保留路径优先于服务 endpoint |
| `map_service_route(matched, parsed)` | 按精确/前缀规则生成 `ServiceRoute`（含上游 host/port/authority/target） |
| `route_request(snapshot, method, target)` | 返回 `GatewayResolution`：`LocalDirectory { json }`、`DirectoryNotFound`、`NodeReserved`、`Service(ServiceRoute)`、`NotFound`、`MethodNotAllowed`、`BadRequest(TargetError)` |
| `render_directory_json(snapshot)` | 仅含启用组、按组/条目 ID 排序、不含 upstream 的确定性 JSON |
| `upstream_authority` / `parse_upstream` | 生成 `host:port`/`[IPv6]:port` 权威字符串；测试与适配器用 HTTP 上游解析辅助 |

### `server`

| 接口/常量 | 说明 |
|---|---|
| `SnapshotProvider` trait | `fn snapshot(&self) -> Arc<RouteSnapshot>`；每次请求读取并持有快照 |
| `GatewayServer` | `new(source)` 默认限制；`with_limits(source, GatewayLimits)`；`source()`、`limits()`、`active_connections()`；`serve_listener(server_listener)`、`serve_listener_with_policy(...)`、`serve_connection(TcpStream)` |
| `GatewayLimits` | `max_concurrent_connections`（默认 64，最小 1）、`max_connection_buffer_bytes`（默认 16 KiB，最小 1024） |
| `GatewayListener` | 由 `GatewayServer` + `TcpListener` + `StopCoordinator` 构造；`new`、`local_addr`、`run`、`finish(panicked)`；将 listener、连接停止 watch 与 `JoinSet` 保存在展开边界外 |
| `GatewayServeOutcome` | 监听错误、排空/中止数、排空/收齐超时、相对 T0 时刻、panic 标志、收齐后活跃任务数等 |
| 资源预算常量 | `MAX_REQUEST_HEAD_BYTES = 32 KiB`、`MAX_HEADER_LINE_BYTES = 8 KiB`、`MAX_HEADER_COUNT = 128`、`MAX_RESPONSE_HEAD_BYTES = 64 KiB`、`MAX_CHUNK_LINE_BYTES = 1024`、`MAX_CHUNK_TRAILER_BYTES = 8 KiB`、`COPY_BUFFER_BYTES = 16 KiB`、`UPSTREAM_CONNECT_TIMEOUT = 10s`、`DEFAULT_GATEWAY_DRAIN_BUDGET = 100ms`、`DEFAULT_GATEWAY_HARD_CUTOFF = 120ms` |

### `lifecycle`

| 接口 | 说明 |
|---|---|
| `StopCoordinator` | 进程级唯一 `T0` 与首因（`OnceLock`）、原子失败位累积、线程退出标志、活动任务计数、可注入信号检查；`request_stop`、`observe_signal`、`observe_stop`、`mark_failure*`、`thread_exited`、任务计数与期限查询 |
| `StopCause` / `StopRecord` / `SignalCheck` | 停止原因（Signal、AdminFailure、StartupFailure、GatewayFailed、GatewayPanic、ControlLost、ThreadExitedUnexpected 等）与记录 |
| 期限常量 | `GATEWAY_DRAIN_BUDGET = 100ms`、`DRAIN_HARD_DEADLINE = 120ms`、`THREAD_TARGET = 160ms`、`TOTAL_SHUTDOWN_BUDGET = 200ms` |
| 期限/评估函数 | `drain_deadline_for`、`task_collection_deadline_for`、`thread_target_for`、`total_deadline_for`、`deadline_exceeded`、`elapsed_since`、`assess_completion_times`、`TimelineOverruns` |
| 失败位常量 | `FAILURE_ADMIN`、`FAILURE_LISTENER`、`FAILURE_PANIC`、`FAILURE_THREAD_EXIT`、`FAILURE_CONTROL_LOST`、`FAILURE_STARTUP`、`FAILURE_DRAIN_TIMEOUT`、`FAILURE_TASKS_ABORTED`、`FAILURE_TASK_COLLECT_TIMEOUT`、`FAILURE_THREAD_TARGET`、`FAILURE_TOTAL_BUDGET`、`FAILURE_TASK_PANIC`、`FAILURE_TASKS_REMAIN`、`FAILURE_LOG_FLUSH`、`FAILURE_CLEANUP`、`FAILURE_TASK_UNEXPECTED_CANCEL` |

## 行为契约摘要

- **路径与路由**：公开前缀 `/api`；`/api` 映射服务路径 `/`；路径不合规、含 `#` 片段或非法 `%`/点段/反斜杠 → 400 且不连接上游；未命中、禁用组、`/api` 外路径 → 404；保留目录路径优先于任何服务 endpoint，非 GET → 405（带 `Allow: GET`）；`/api/directory/{node_ref}` → 404 JSON；`/api/node:` → 501。
- **HTTP 分帧与边界**：支持 HTTP/1.1 与 1.0；`Content-Length`、chunked、Until-EOF、HEAD/204/304 语义；拒绝重复/冲突 `Content-Length`（含相同重复、逗号列表、`+` 前缀）、CL 与 TE 并存、多条或非 `chunked` TE、obs-fold、非法头名/控制字符、非法 chunk 行/结束 CRLF、非法 trailers、请求体提前 EOF；请求头超限 431；版本非 1.0/1.1 返回 505；本地错误响应后关闭连接且不再解析剩余字节。
- **流式与全双工**：请求体/响应体按块流式转发并逐块刷新，不整包缓冲；上传与响应并发推进，上游在请求体未传完时提前响应会立即回传、取消剩余上传并关闭客户端连接；实现双向背压；客户端断开或静默上游可取消并回收 upstream 连接。
- **头与连接管理**：剥离逐跳头（`Connection` 及其列名、`Keep-Alive`、`Proxy-*`、`TE`、`Trailer`、`Transfer-Encoding`、`Upgrade`）；`Host` 重写为 upstream 权威地址；`Expect: 100-continue` 由网关应答并从上游请求移除；上游连接一次请求后关闭；满足分帧条件且客户端 keep-alive 时可顺序复用客户端连接。
- **资源与并发**：监听入口与公开 `serve_connection` 共用同一实例并发许可与活跃计数，超限连接立即关闭且不触达 upstream；每连接读写缓冲受 `GatewayLimits` 预算约束；固定头/行/头数/chunk/trailer 上限；上游连接超时 10 秒，无全局读取超时（支持长流）。
- **生命周期**：监听、任务集合与连接停止信号在可展开边界外持有；停止优先于分派，accept 错误走统一收尾；按 `D = min(G + 100ms, T0 + 120ms)` 排空、截止后 abort 并安全收齐至 `T0 + 120ms` 诊断、线程目标 `T0 + 160ms`、总释放 `T0 + 200ms`；panic 路径跳过自然排空直接取消并收齐；统一分类 join 结果（预期取消/意外取消/panic 分离失败位）。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出与公共常量/函数重导出 |
| [`src/mapping.rs`](src/mapping.rs) | 原始目标解析、公开路径分类、精确/前缀路由映射、目录 JSON 渲染，含 8 项单元测试 |
| [`src/lifecycle.rs`](src/lifecycle.rs) | `StopCoordinator`、首因/T0、失败位、绝对期限与完成时刻评估，含 5 项单元测试 |
| [`src/server.rs`](src/server.rs) | HTTP 解析/转发/全双工/背压/取消/预算、`GatewayServer`、`GatewayListener` 生命周期收尾与 5 项单元测试（join 分类、最终收齐超限、退出守卫与模拟注入） |
| [`tests/http_gateway.rs`](tests/http_gateway.rs) | 26 项真实 TCP 集成测试：映射与编码路径、流式双向、取消与恢复、方法/头/HEAD、keep-alive、保留目录、禁用组、Until-EOF、非法路径零上游 accept、请求/响应消息边界、chunked trailers、全双工提前响应、双向慢端背压（32 MiB）、静默上游取消、同实例恢复、并发/缓冲预算、错误后连接关闭、单响应头竞争、公开/监听共享预算 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `nexcab-core`、`tokio 1.54`（`io-util`/`macros`/`net`/`rt`/`sync`/`time`，测试另用 `rt-multi-thread`）；不依赖 SQLite/daemon |

## 上下游依赖关系

- **依赖**：`nexcab-core`（`RouteSnapshot`、`RouteMatch`、`Upstream`、`EndpointType`、`validate_http_path`）与 `tokio 1.54`。
- **上游调用方**：`nexcab-daemon::gateway`（`RegistryRouteSource` 实现 `SnapshotProvider`，`GatewayService` 在专用线程运行 `GatewayListener`）与 `nexcab-daemon::app`（停止协调器、分阶段收尾）。
- **不依赖**：`nexcab-platform`、`nexcab-protocol`、`nexcab-transport`、`nexcab-client`、`nexcab-cli`、`nexcab-daemon`；本 crate 不读取 TOML、不查询 SQLite、不查询 DNS 超时之外的持久状态。

## 已实现功能

- 精确/前缀路由匹配与四项 CAB-008 路径映射契约、原始编码路径与保留路径处理。
- 本地目录 JSON（仅启用服务组、确定性排序、不含 upstream）。
- HTTP/1.1/1.0 请求解析、响应生成、分帧校验与错误分类（400/404/405/431/501/502/505）。
- 双向流式转发、全双工上传与响应并发、客户端提前断开/静默上游取消回收、慢端背压、keep-alive 顺序复用。
- 并发连接与缓冲预算、头部/chunk/trailer 预算、上游连接超时。
- 上游中断后同实例恢复；错误后连接关闭且不解析剩余正文；trailers 原样转发且 `Trailer` 声明头剥离；上传失败与提前响应竞争只写一个响应头。
- `GatewayListener` 受控监听生命周期、共享 `StopCoordinator` 绝对期限排空/中止/安全收齐与 join 结果分类，兼容旧 `serve_listener`/`serve_listener_with_policy` 包装。
- 自动化测试覆盖 H1 四个映射用例与 H2 精确/前缀重叠双序（后者在 `nexcab-daemon` 的 `gateway_service` 测试中）。

## 部分实现 / 原型 / 未实现项

- **仅明文 HTTP/1.0/1.1**：不支持 TLS、HTTP/2、WebSocket/Upgrade（101 返回 502）、代理认证、请求/响应压缩变换。
- **跨节点与后续能力未实现**：`/api/node:` 仅返回 501（CAB-014）；`/api/directory/{node_ref}` 仅返回 404（CAB-012）；不按健康状态拦截（CAB-013）；不做撤销宽限期（CAB-015）；不含 TCP 监听/转发/端口分配（CAB-016）。
- **消息边界仅定向补证**：已覆盖契约内的分帧/头/chunk/trailer/提前 EOF/竞争边界，但未进行完整漏洞挖掘或请求走私审计，不代表全面安全签署。
- **注入测试有限**：真实 OS accept 错误、线程/runtime 创建失败、绑定后日志刷新失败、真实墙钟延迟/超限、真实双顺序进程竞态等未实测；`lifecycle`/`listener` 仅以单元、时间算术和模拟注入验证。
- **性能未测量**：无吞吐、尾延迟、连接数或 24 小时稳定性基准；请求/响应体无总字节上限（流式有界缓冲设计，但不拒绝超大流）。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-gateway --locked
```

- 单元测试 18 项：`mapping.rs` 8 项、`lifecycle.rs` 5 项、`server.rs` 5 项。
- 集成测试 26 项：`crates/gateway/tests/http_gateway.rs`，全部使用真实回环 TCP upstream/gateway。
- 相关跨 crate 覆盖：`nexcab-daemon` 的 `gateway_service`（4 项：H2 双序、快照/通知恢复、SQLite 隔离与重启）和 `gateway_daemon_e2e`（9 项真实进程）。
- Linux：CAB-008 实现基线 `4404bd2` 上全部通过；项目负责人独立 R05 复跑 100/100 定向及真实进程 QA 25/25，同实现 workspace 五项检查 316/316（见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 目标（`x86_64-pc-windows-gnu`）：`http_gateway` 等 27 个测试程序与 2 个产品程序编译链接通过；Windows 真机运行未验证。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证。

## 已知限制

- 请求/响应头与 chunk/trailer 受固定预算限制；请求/响应体本身不设总大小上限，长流会持续占用连接与上游资源，资源上限见 `GatewayLimits`。
- 上游连接超时固定 10 秒；没有全局读取/idle 超时；不提供重试、熔断或背压外的流量整形。
- 每个 upstream 连接只服务一次请求（发送 `Connection: close`）；无连接池。
- 不支持 HTTP 流水线；响应等待期间客户端提前发送的数据只保存在有界缓冲，超出预算按断开处理。
- 保留路径按原始路径字符串判定，不做规范化；`%64irectory` 等编码形式按普通服务路径处理。
- 错误响应会关闭当前客户端连接（包括 404/405 等），不保持 keep-alive。
- Windows 目标只验证编译链接；网关停止信号/预算场景仅在 Unix 真实进程测试中覆盖。

## 相关文档

- [工作区总览](../../README.md)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [HTTP 网关路径与映射契约](../../.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)
- [HTTP 路径注册与路由](../../.agents/notes/decisions/2026-12-14-HTTP路径注册与路由.md)
- [CAB-008 停止与线程退出协调方案](../../docs/architecture/2026-12-14-CAB-008-停止与线程退出协调方案.md)
- [CAB-008 监听契约](../../docs/architecture/2026-12-14-CAB-008-监听契约草案.md)
- CAB-008 实施报告（本机工作记录，不随仓库发布）
- CAB-008 R05 复审（本机工作记录，不随仓库发布）
- CAB-008 独立 QA（本机工作记录，不随仓库发布）
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
