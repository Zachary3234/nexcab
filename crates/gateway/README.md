# nexcab-gateway

## 职责与边界

`nexcab-gateway` 提供 HTTP/1.0、HTTP/1.1 流式转发、WebSocket 升级、本机服务目录与 TCP 浏览器跳转。网关从 `SnapshotProvider` 获取不可变路由快照，由 daemon 注入 `CredentialValidator`、`RemoteNodeRouter` 和 `TcpEntryResolver`。daemon 负责配置、持久存储、节点授权、TCP 映射与监听。

## 适用场景与调用方式

`nexcab-gateway` 是库 crate，不生成可执行文件。典型使用方式：

- 由 `nexcabd` 在专用 tokio 线程中创建 `GatewayServer` 与 `GatewayListener`，绑定网关监听地址（`[daemon].gateway` 默认 `127.0.0.1:5080`，允许显式非回环并记录启动安全警告。配置含根级 `[gateway]` 时拒绝启动），通过 `RegistryRouteSource` 读取当前路由快照；
- 测试或嵌入场景可实现 `SnapshotProvider` 提供固定 `RouteSnapshot`，使用 `GatewayServer::new`/`with_limits` 与 `serve_listener`/`serve_listener_with_policy`/`serve_connection`；
- 需要纯映射判断时直接调用 `route_request`/`classify_public_path`/`classify_tcp_path`；
- 通过 `GatewayServer::with_tcp_entry_resolver` 注入远程 TCP 跳转解析器。缺少解析器时，形状合法的远程跳转请求返回 501。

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

### `auth`

| 接口/常量 | 说明 |
|---|---|
| `GATEWAY_COOKIE_NAME` / `TOKEN_QUERY_PARAM` / `MAX_CREDENTIAL_LEN` | 入口会话 cookie 名 `nexcab_gateway_token`、首连凭据查询参数 `token`、凭据长度上限 256 字节 |
| `CredentialOutcome` | `Valid` / `Invalid`（配置驱动凭据存储；无运行期撤销变体） |
| `CredentialValidator` trait | daemon 注入的凭据校验（`fn validate(&self, credential) -> CredentialOutcome`）；每请求调用一次，实现须廉价、非阻塞且不记录凭据值 |
| `EntryContext` | 单请求入口上下文：`peer`（来源地址，访问控制消费）、`method`、`target`（已过 `parse_request_target` 的原始目标）、`headers` |
| `EntryDecision` | 入口判定结果：`allow`、剥离凭据参数后的 `target`、剥离网关 cookie 后的 `headers`（`None` 不变）、响应 `set_cookie` |
| `decide_entry(context, validator)` | 共享入口判定：查询 `token` 参数全部有效才放行并种植 cookie；cookie 单独校验；缺失/无效统一拒绝 |

### `mapping`

| 接口 | 说明 |
|---|---|
| `GATEWAY_PREFIX` / `RESERVED_DIRECTORY_PUBLIC` / `RESERVED_NODE_PUBLIC_PREFIX` | `/api`、`/api/directory`、`/node:` |
| `RESERVED_TCP_PUBLIC_PREFIX` | `/tcp/` |
| `classify_tcp_path(path)` | `Option<TcpPath>` 包含 `Local { service_id }` 和 `NotFound`。有节点选择段时传入该段之后的原始路径进行分类 |
| `parse_request_target(target)` | 校验 origin-form 目标并拆分原始 path 与 query；拒绝片段、空白/控制字符与非法路径 |
| `classify_public_path(path)` | `OutsideGateway`、`LocalDirectory`、`DirectoryNotFound`、`NodeRoute { node_ref, path }` 或 `Service(&str)`。`NodeRoute` 返回原始选段和剩余路径 |
| `map_service_route(matched, parsed)` | 按精确/前缀规则生成 `ServiceRoute`（含上游 host/port/authority/target） |
| `route_request(snapshot, method, target)` | 解析 `GatewayResolution`，包括本机与远端 HTTP、TCP 路由决策、目录和拒绝结果。远端 HTTP 的 `NodeRoute` 持有解码后的节点引用、原始服务路径和独立的原始查询串 |
| `render_directory_json(snapshot)` | 仅含启用组、按组/条目 ID 排序、不含 upstream 的确定性 JSON |
| `upstream_authority` / `parse_upstream` | 生成 `host:port`/`[IPv6]:port` 权威字符串；测试与适配器用 HTTP 上游解析辅助 |

### `server`

| 接口/常量 | 说明 |
|---|---|
| `SnapshotProvider` trait | `fn snapshot(&self) -> Arc<RouteSnapshot>`；每次请求读取并持有快照 |
| `GatewayServer` | `new(source)` 默认限制；`with_limits(source, GatewayLimits)`；`with_tcp_entry_resolver(Arc<dyn TcpEntryResolver>)`；`with_gateway_auth(Arc<dyn CredentialValidator>)`（缺省不做入站校验）；`source()`、`limits()`、`active_connections()`；`serve_listener(server_listener)`、`serve_listener_with_policy(...)`、`serve_connection(TcpStream)` |
| `GatewayLimits` | `max_concurrent_connections` 默认 64，最小 1。`max_connection_buffer_bytes` 默认 16 KiB，最小 1 KiB，参与入站请求行与字段行的限额计算。生效限额为 `min(8 KiB, max(1 KiB, max_connection_buffer_bytes))`，包含 CRLF。 |
| `GatewayListener` | 由 `GatewayServer` + `TcpListener` + `StopCoordinator` 构造；`new`、`local_addr`、`run`、`finish(panicked)`；将 listener、连接停止 watch 与 `JoinSet` 保存在展开边界外 |
| `GatewayServeOutcome` | 监听错误、排空/中止数、排空/收齐超时、相对 T0 时刻、panic 标志、收齐后活跃任务数等 |
| 资源预算常量 | `MAX_REQUEST_HEAD_BYTES = 32 KiB`、`MAX_HEADER_LINE_BYTES = 8 KiB`、`MAX_HEADER_COUNT = 128`、`MAX_RESPONSE_HEAD_BYTES = 64 KiB`、`MAX_CHUNK_LINE_BYTES = 1024`、`MAX_CHUNK_TRAILER_BYTES = 8 KiB`、`UPSTREAM_CONNECT_TIMEOUT = 10s`、`DEFAULT_GATEWAY_DRAIN_BUDGET = 100ms`、`DEFAULT_GATEWAY_HARD_CUTOFF = 120ms` |
| `COPY_BUFFER_BYTES` | 公开导出的常量为 16 KiB。普通 HTTP 转发按 Hyper 正文帧流式处理并施加背压，该常量不参与分配。WebSocket 中继使用独立的每方向 16 KiB 缓冲。 |

### `tcp`

| 接口 | 说明 |
|---|---|
| `TcpEntryResolver` trait | `resolve_entry(node_ref, service_id) -> TcpRedirectFuture`。daemon 使用解码后的节点引用和原始条目 ID 只读查询端口并核验入口门禁 |
| `TcpRedirectError` | `NodeNotFound` 对应节点引用无匹配，`AmbiguousNodeReference` 对应歧义，`Unauthorized` 对应授权失败，`NotFound` 对应条目或映射缺失，`Unavailable` 对应端口、会话、能力或解析通道未就绪 |
| `TcpRedirectFuture` | `Pin<Box<dyn Future<Output = Result<u16, TcpRedirectError>> + Send + 'a>>` |

### `pool`

| 接口/常量 | 说明 |
|---|---|
| `UpstreamPool<S>` | 按 `PoolKey` 隔离的上游连接池；`new(dialer, limits)` 返回 `Arc` 供两个 runtime 共享全局限额；`acquire(key, validity, on_stale)`、`invalidate_entry(entry_id)`、`stop()`、`spawn_reaper(interval)`、`stats()`、`key_stats(key)` |
| `PoolKey` / `CallerDomain` | 池身份：服务条目 ID + 不可复用登记权威（`host:port`）+ 调用方安全域；`CallerDomain::Local` 为本机网关域，`Owner { peer_node_id, grant_epoch, session_generation }` 为服务所属节点预留的隔离维度 |
| `PoolLimits` | 隔离验证使用的默认限额：每服务在途 16/空闲 2，全局在途 128/空闲 32，排队每服务 16/全局 128、等待上限 1s，空闲 30s、寿命 5min；零值回退默认，每服务上限钳制到全局 |
| `Lease<S>` | 一次一连接的在途租约；`stream_mut()` 供本次请求使用，`mark_clean()` 显式确认事务干净后才允许还池，drop 默认关闭 |
| `AcquireError` | `PoolFull`/`WaitTimeout`/`Stopped`（调用方映射 503）、`InvalidKey`（重新解析路由）、`Stale`（单次重选预算耗尽，可回退池外新建）、`Dial(io::Error)`（沿用既有建连失败映射） |
| `UpstreamDialer<S>` / `DialFuture<S>` | 注入拨号闭包，返回装箱 future；建连截止（本机 10s、owner 5s）由拨号方持有 |
| 默认常量 | `DEFAULT_PER_SERVICE_IN_FLIGHT`、`DEFAULT_PER_SERVICE_IDLE`、`DEFAULT_GLOBAL_IN_FLIGHT`、`DEFAULT_GLOBAL_IDLE`、`DEFAULT_PER_SERVICE_QUEUED`、`DEFAULT_GLOBAL_QUEUED`、`DEFAULT_WAIT_BUDGET`、`DEFAULT_IDLE_TIMEOUT`、`DEFAULT_CONNECTION_LIFETIME`、`DEFAULT_REAP_INTERVAL` |

### `lifecycle`

| 接口 | 说明 |
|---|---|
| `StopCoordinator` | 进程级唯一 `T0` 与首因（`OnceLock`）、原子失败位累积、线程退出标志、活动任务计数、可注入信号检查；`request_stop`、`observe_signal`、`observe_stop`、`mark_failure*`、`thread_exited`、任务计数与期限查询 |
| `StopCause` / `StopRecord` / `SignalCheck` | 停止原因（Signal、AdminFailure、StartupFailure、GatewayFailed、GatewayPanic、ControlLost、ThreadExitedUnexpected 等）与记录 |
| 期限常量 | `GATEWAY_DRAIN_BUDGET = 100ms`、`DRAIN_HARD_DEADLINE = 120ms`、`THREAD_TARGET = 160ms`、`TOTAL_SHUTDOWN_BUDGET = 200ms`（运行时释放，存储收尾另计） |
| 期限/评估函数 | `drain_deadline_for`、`task_collection_deadline_for`、`thread_target_for`、`total_deadline_for`、`deadline_exceeded`、`elapsed_since`、`assess_completion_times`、`TimelineOverruns` |
| 失败位常量 | `FAILURE_ADMIN`、`FAILURE_LISTENER`、`FAILURE_PANIC`、`FAILURE_THREAD_EXIT`、`FAILURE_CONTROL_LOST`、`FAILURE_STARTUP`、`FAILURE_DRAIN_TIMEOUT`、`FAILURE_TASKS_ABORTED`、`FAILURE_TASK_COLLECT_TIMEOUT`、`FAILURE_THREAD_TARGET`、`FAILURE_TOTAL_BUDGET`、`FAILURE_TASK_PANIC`、`FAILURE_TASKS_REMAIN`、`FAILURE_LOG_FLUSH`、`FAILURE_CLEANUP`、`FAILURE_TASK_UNEXPECTED_CANCEL` |

## 行为契约摘要

公开请求目标、路径映射、错误、目录过滤和预算遵循[本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)。跨节点准入与撤销见[节点通信与服务协作](../../docs/architecture/2026-12-17-节点通信与服务协作.md)，进程收尾见[停止与收齐](../../docs/architecture/2026-12-11-NexCab核心系统设计书.md#停止与收齐)。

### HTTP 驱动与边界适配

生产路径由 Hyper 驱动 HTTP/1 连接与正文流。[`http`](src/http.rs) 使用 `httparse` 解析头及分块语法，并在 Hyper 连接边界执行严格预检、分帧检查和原始尾字段保留。内部的字节状态机只追踪契约所需的分帧边界和写出进度，不缓冲整份正文。[请求预检](src/http/preflight.rs)保留原始目标及头部，[响应观察器](src/http/framing.rs)核对完整响应边界，由[连接驱动](src/http/connection.rs)在前序响应实际写出并刷新后才放行延迟错误。请求和响应各自的尾字段写入器在终止块注入已经校验的原始尾字段。

### HTTPS 上游实现

[`tls`](src/tls.rs) 为业务 HTTPS、经 TLS 的 WebSocket 和 daemon 健康探针提供 TLS 拨号。拨号显式选择与 SSH 传输共用的 AWS-LC provider。[依赖清单](Cargo.toml)声明 rustls 显式启用的 TLS 1.2 和混合密钥交换偏好，并关闭 TLS 库日志。

[`TrustLoader`](src/trust.rs)把系统信任根读取和解析移到有界阻塞线程，探针使用独立的工作池。每次拨号重新加载信任，`SSL_CERT_FILE` 或 `SSL_CERT_DIR` 按 `rustls-native-certs` 约定覆盖系统默认信任来源。读源失败或没有可用根时拨号失败，单个畸形 PEM 段可跳过。TLS 身份、ALPN、失败处理及对外截止见[上游与 TLS](../../docs/api/2026-12-14-本机HTTP网关协议.md#上游与-tls)。超时不提前释放加载作业占用的容量，停止时由各工作线程自行退出。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出与公共常量/函数重导出 |
| [`src/auth.rs`](src/auth.rs) | 共享入口判定、`?token=` 提取与查询剥离、网关 cookie 读取/剥离/种植、`CredentialValidator` 注入点 |
| [`src/mapping.rs`](src/mapping.rs) | 原始目标解析、公开路径分类、`/tcp/` 族分类与本地跳转解析、精确/前缀路由映射、目录 JSON 渲染 |
| [`src/http.rs`](src/http.rs) | Hyper 驱动与请求前置校验、分帧观察、线上写出门禁和尾字段适配 |
| [`src/tls.rs`](src/tls.rs) · [`src/trust.rs`](src/trust.rs) | HTTPS 拨号及有界系统信任根加载 |
| [`src/ws.rs`](src/ws.rs) · [`src/remote.rs`](src/remote.rs) | 升级、透明中继及跨节点路由接入 |
| [`src/lifecycle.rs`](src/lifecycle.rs) | `StopCoordinator`、首因/T0、失败位、绝对期限与完成时刻评估 |
| [`src/pool.rs`](src/pool.rs) | 上游连接池核心：身份 key、限额与排队票据（RAII，镜像调用预算）、还池/关闭判定、失效、单次重选预算、T0 停止、reaper 与统计 |
| [`src/server.rs`](src/server.rs) | HTTP 解析/转发/全双工/背压/取消/预算、`/tcp/` 302/错误响应渲染与 `TcpEntryResolver` 注入、`GatewayServer`、`GatewayListener` 生命周期收尾（join 分类、最终收齐超限、退出守卫与模拟注入） |
| [`src/tcp.rs`](src/tcp.rs) | `TcpEntryResolver`/`TcpRedirectError`/`TcpRedirectFuture` 远程解析钩子 |
| [`tests/http_gateway.rs`](tests/http_gateway.rs) | 真实 TCP 集成测试：映射与编码路径、流式双向、取消与恢复、方法/头/HEAD、keep-alive、保留目录、禁用组、Until-EOF、非法路径零上游 accept、请求/响应消息边界、chunked trailers、全双工提前响应、双向慢端背压（32 MiB）、静默上游取消、同实例恢复、并发/缓冲预算、错误后连接关闭、单响应头竞争、公开/监听共享预算 |
| [`tests/tcp_entry.rs`](tests/tcp_entry.rs) | 本机与节点优先 TCP 跳转、302 地址、选择段与原始条目 ID、旧路径拦截、解析器异常的状态码和空跳转正文 |
| [`tests/upstream_pool.rs`](tests/upstream_pool.rs) | 连接池隔离实验：编号回环上游 fixture（accept 编号、按连接记录请求与关闭），由上游连接编号证明复用与隔离——同 key 顺序复用、跨条目/权威/安全域隔离、在途上限排队后复用空闲、池满/等待超时 503 族、空闲/寿命淘汰与最旧先淘汰、全局空闲上限、服务变更失效、陈旧单次重选与预算耗尽、脏关闭不重放、T0 停止、排队票据取消释放、全局在途共享 |
| [`Cargo.toml`](Cargo.toml) | 声明依赖版本和启用特性，解析版本见 [Cargo.lock](../../Cargo.lock) |

## 上下游依赖关系

- 复用 `nexcab-core` 的领域模型及快照。HTTP 驱动由 Hyper 提供，异步运行时为 Tokio，上游 TLS 由 rustls 与 tokio-rustls 提供。
- **上游调用方**：`nexcab-daemon::gateway`（`RegistryRouteSource` 实现 `SnapshotProvider`，`GatewayService` 在专用线程运行 `GatewayListener`）与 `nexcab-daemon::app`（停止协调器、分阶段收尾）。
- 跨节点路由和映射查询使用 daemon 注入的接口。

## 已实现功能

- `GatewayListener` 与公开连接入口共用连接额度。监听、任务集合和停止信号保存在 panic 展开边界外，`StopCoordinator` 统一评估排空、中止与收齐结果。
- `GatewayServer` 通过同一入口判定处理本机与远程路由。认证凭据经配置注入，运行期没有签发、轮换或撤销接口，变更配置后须重启。[入站凭据认证](../../docs/api/2026-12-14-本机HTTP网关协议.md#入站凭据认证)
- WebSocket 升级独占连接。`WsEntrySessions` 由 daemon 注册提交逻辑驱动，条目删除、禁用、改私有或撤下策略时终止关联会话。[WebSocket 协议与预算](../../docs/api/2026-12-14-本机HTTP网关协议.md#websocket-升级)

## 部分实现 / 原型 / 未实现项

`pool` 只用于隔离验证。生产普通 HTTP 请求独占上游连接并发送 `Connection: close`。跨节点 SSH 业务通道始终不入池。

池以服务条目、登记权威和调用方安全域隔离连接。归还要求租约已标记干净、身份仍有效且空闲额度可用。提前响应且上传未确认、连接截断、I/O 出错、身份失效和停止均关闭连接。服务变更关闭对应空闲连接，并拒收在途连接。取到陈旧空闲连接时只能在原调用截止内重选一次。未来接入生产路径须保留逐请求的尾字段捕获和重绑定，并先经独立评审与负责人核验。

## 测试

`cargo test --locked -p nexcab-gateway`

连接池定向：`cargo test --locked -p nexcab-gateway --test upstream_pool`（隔离实验）与 `cargo test --locked -p nexcab-gateway pool::tests`（核心单测）。

## 已知限制

- 入站仅支持明文 HTTP/1.0 与 HTTP/1.1。入站 TLS 终止、HTTP/2、代理认证与压缩变换未实现。
- 正文按有界分块流式转发，长流持续占用连接。对外限额见[资源预算](../../docs/api/2026-12-14-本机HTTP网关协议.md#资源预算)。完整安全审计、吞吐、尾延迟和长时间稳定性测试尚未完成。

## 相关文档

- [快速开始](../../README.md#快速开始)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [HTTP 路径注册与网关映射](../../.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)
- [监听与就绪](../../docs/architecture/2026-12-11-NexCab核心系统设计书.md#监听与就绪)
- [核心系统设计书](../../docs/architecture/2026-12-11-NexCab核心系统设计书.md)
- [平台验证边界](../../tests/README.md#平台与模拟边界)
