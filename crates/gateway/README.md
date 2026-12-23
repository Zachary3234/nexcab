# nexcab-gateway

阶段编号来自[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。

> 注：验收矩阵中的 **H1、H2 是用例编号，不是 HTTP/2 协议**。本 crate 不支持 HTTP/2；HTTP/2.0 请求按协议版本错误返回 505。

## 职责与边界

`nexcab-gateway` 实现 CAB-008 的本机 HTTP/1.1 网关数据面：

- `mapping`：从原始请求目标解析路径/查询、剥离 `/api` 公开前缀、精确/前缀路由匹配、上游 URI 映射、保留路径分类、本地目录 JSON 生成与 `/tcp/` 保留路径族分类/本地跳转解析；
- `auth`：共享入口判定 `decide_entry`（来源上下文 + 入站凭据校验）、`?token=` 首连凭据提取与查询剥离、`nexcab_gateway_token` cookie 读取/剥离/种植与注入式 `CredentialValidator` 校验；
- `tcp`：`/tcp/node:{node_ref}/{service_id}` 远程解析钩子 `TcpEntryResolver`（daemon 注入，返回分配端口）与错误分类 `TcpRedirectError`；
- `server`：`GatewayServer`/`GatewayListener`、HTTP/1.1 与 HTTP/1.0 解析、流式双向转发、全双工上传与响应、背压、取消释放、错误分类、资源预算、`/tcp/` 302/错误响应渲染与可控停止/收尾；
- `ws`：本机 WebSocket 数据面（P5，CAB-008/014）：仅对显式启用 WebSocket 的本地 `http_path` 条目执行受控 HTTP/1.1 `Upgrade` 事务——握手校验、Origin/子协议策略、会话准入上限、上游 `101` 校验通过后才提交 `101`，随后以固定每方向缓冲做有界透明双向转发（不整帧/整消息累积），取消/EOF/无进展拆除带有限关闭预算；WS 会话不进入连接池，上游连接被该会话独占直至拆除。每个已提交的本机会话在 `WsEntrySessions` 表中按 `(group_id, entry_id)` 登记，daemon 把同一张表接到服务登记提交路径：登记项被删除/禁用/改私有/撤下 WebSocket 策略时，对应会话经裁决 D 关闭双端（best-effort 1001 Close，绝不使用保留码 1006）；握手在途时登记项被撤下同样取消（不提交 `101`）；入口节点的跨节点 WS 升级（P5 W2）在注入的 `RemoteNodeRouter::open_service_ws` 成功打开 owner 业务流后转发客户端握手、校验 owner `101`（`Sec-WebSocket-Accept` 与客户端 key 一致）后提交并中继，owner 的非 101 应答按 501/503/504/502 映射，绝不降级为普通代理；入口侧远端握手交换受独立 WS 握手期限（到期 504）约束并观察连接停止 watch（停机中止在途握手）。WS 上游拨号复用 https 拨号语义（W0 §6）：`https://` 条目经 `tls` 模块 `connect_https_upstream` 的 OS 信任 TLS 拨号（含 OS CA 信任），明文条目保持普通 TCP 拨号；WS 业务流不入连接池。WS 上游握手期限（10 秒）是 W0 §6 的独立 WS 握手限额，与 owner 节点连接期限（5 秒）不同，两者不可互换；
- `lifecycle`：进程级停止协调器 `StopCoordinator`、首因与共享绝对期限、失败位与完成时刻评估；
- `pool`：P5 上游 HTTP 连接池核心（CAB-008/CAB-014）——按完整身份隔离的上游连接身份与生命周期、并发/空闲/排队限额、空闲与寿命淘汰、服务变更失效、单次重选预算与 T0 停止语义。**当前为隔离验证完成的核心模块，尚未接入生产代理路径**；接入属独立启用步骤，须先经独立评审（见「部分实现」）；
- `tls`：上游 TLS 拨号——`connect_https_upstream` 每次拨号加载 OS 信任根，登记 DNS 名用 SNI 与 DNS SAN 验证、IP 字面量用 IP SAN 验证且不发 SNI，ALPN 仅提供标准 `http/1.1`（拒绝协商出的 `h2`、非标准 `h1` 与未知协议；无协商时按 HTTP/1.1 继续），TLS、证书或信任加载失败按连接错误映射、不降级明文；
- `trust`：`TrustLoader` 有界阻塞工作域——同步 OS 信任读取/解析移出 current-thread runtime，固定小工作槽 + 有界等待队列，调用方单一单调绝对截止覆盖排队、根加载、DNS、TCP 与握手；每次拨号取新鲜信任快照（不缓存、不回退），迟到结果丢弃；停止不等待 worker：drop 仅置停止标记并关闭通道，排队作业快速失败（不执行加载），在途作业结果仍受调用方截止约束，各 worker 线程自行退出，因此 drop 不会突破调用方停止预算（如网关线程 join、健康探针 150ms 预算）；信任边界：按 `rustls-native-certs` 库语义尊重 OS 约定的 `SSL_CERT_FILE`/`SSL_CERT_DIR` 环境覆盖（见模块文档），软件自身不提供任何 CA 配置。

边界之外：

- 只读取 `SnapshotProvider` 返回的不可变 `RouteSnapshot`；**不访问 SQLite、服务 TOML 文件或 `ServiceRegistry`**，路由源适配器 `RegistryRouteSource` 在 `nexcab-daemon::gateway`；入站凭据存储由 daemon 注入（`CredentialValidator`），本 crate 不持有令牌配置；
- 连接池核心不执行任何 I/O（拨号由注入的 `UpstreamDialer` 完成并自带建连截止），不感知 Hyper 适配；业务流（跨节点 SSH 通道）绝不入池；
- 不包含节点的传输层（`nexcab-transport`）；`/api/node:` 路由由注入的 `RemoteNodeRouter` 提供（CAB-014，见 `nexcab-daemon::invoke`），未注入时保持 501；
- 不包含远程目录（CAB-012）：`/api/directory/{node_ref}` 返回 404；
- 不按健康状态拦截（CAB-013）；撤销宽限期的强制通道关闭由 `nexcab-daemon::invoke` 在 gateway 代理通道外发起（CAB-015）；不实现 TCP 监听/转发或端口分配（CAB-016，在 `nexcab-daemon`）；`/tcp/` 跳转族只做分类与重定向渲染，远程解析委托注入的 `TcpEntryResolver`，不创建监听器、不改变映射；
- 上游支持 `http://` 与 `https://`（`https://` 经 `tls` 模块 TLS 拨号上游，信任根来自 OS 信任库）；入站仍为明文 HTTP/1.0/1.1、不做 TLS 终止；WebSocket/Upgrade 仅支持显式启用的条目（见 `ws` 模块），跨节点 WS 转发（P5 W2）要求会话协商 `websocket:1` 且 owner 条目启用 WebSocket 策略，未实现 WS 专属限额的数值裁决；不支持代理认证或压缩变换。

## 适用场景与调用方式

`nexcab-gateway` 是库 crate，不生成可执行文件。典型使用方式：

- 由 `nexcabd` 在专用 tokio 线程中创建 `GatewayServer` 与 `GatewayListener`，绑定网关监听地址（`[daemon].gateway` 默认 `127.0.0.1:5080`，允许显式非回环并记录启动安全警告；原 legacy `[gateway]` 表已剔除、作为未知表忽略），通过 `RegistryRouteSource` 读取当前路由快照；
- 测试或嵌入场景可实现 `SnapshotProvider` 提供固定 `RouteSnapshot`，使用 `GatewayServer::new`/`with_limits` 与 `serve_listener`/`serve_listener_with_policy`/`serve_connection`；
- 需要纯映射判断时直接调用 `route_request`/`classify_public_path`/`classify_tcp_path`；
- 需要 `/tcp/node:` 远程跳转时由 daemon 注入 `TcpEntryResolver`（`GatewayServer::with_tcp_entry_resolver`）；未注入时该路径返回 501。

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
| `GATEWAY_PREFIX` / `RESERVED_DIRECTORY_PUBLIC` / `RESERVED_NODE_PUBLIC_PREFIX` | `/api`、`/api/directory`、`/api/node:` |
| `RESERVED_TCP_PUBLIC_PREFIX` / `RESERVED_TCP_NODE_PREFIX` | `/tcp/`、`/tcp/node:` |
| `classify_tcp_path(path)` | `Option<TcpPath>`：`Local { service_id }`、`Remote { node_ref, service_id }`、`InvalidNodeRef`（400）、`NotFound`（404）；裸 `/tcp` 与 `/tcpfoo` 等相似路径不属该族 |
| `parse_request_target(target)` | 校验 origin-form 目标并拆分原始 path 与 query；拒绝片段、空白/控制字符与非法路径 |
| `classify_public_path(path)` | `OutsideGateway`、`LocalDirectory`、`DirectoryNotFound`、`NodeReserved`、`Service(&str)`；保留路径优先于服务 endpoint |
| `map_service_route(matched, parsed)` | 按精确/前缀规则生成 `ServiceRoute`（含上游 host/port/authority/target） |
| `route_request(snapshot, method, target)` | 返回 `GatewayResolution`：`LocalDirectory { json }`、`DirectoryNotFound`、`NodeReserved`、`Service(ServiceRoute)`、`TcpRedirect { location }`、`TcpRemote { node_ref, service_id }`、`NotFound`、`MethodNotAllowed`、`BadRequest(TargetError)`；`/tcp/` 族在 `/api` 服务路由之前评估 |
| `render_directory_json(snapshot)` | 仅含启用组、按组/条目 ID 排序、不含 upstream 的确定性 JSON |
| `upstream_authority` / `parse_upstream` | 生成 `host:port`/`[IPv6]:port` 权威字符串；测试与适配器用 HTTP 上游解析辅助 |

### `server`

| 接口/常量 | 说明 |
|---|---|
| `SnapshotProvider` trait | `fn snapshot(&self) -> Arc<RouteSnapshot>`；每次请求读取并持有快照 |
| `GatewayServer` | `new(source)` 默认限制；`with_limits(source, GatewayLimits)`；`with_tcp_entry_resolver(Arc<dyn TcpEntryResolver>)`；`with_gateway_auth(Arc<dyn CredentialValidator>)`（缺省不做入站校验）；`source()`、`limits()`、`active_connections()`；`serve_listener(server_listener)`、`serve_listener_with_policy(...)`、`serve_connection(TcpStream)` |
| `GatewayLimits` | `max_concurrent_connections`（默认 64，最小 1）、`max_connection_buffer_bytes`（默认 16 KiB，最小 1024） |
| `GatewayListener` | 由 `GatewayServer` + `TcpListener` + `StopCoordinator` 构造；`new`、`local_addr`、`run`、`finish(panicked)`；将 listener、连接停止 watch 与 `JoinSet` 保存在展开边界外 |
| `GatewayServeOutcome` | 监听错误、排空/中止数、排空/收齐超时、相对 T0 时刻、panic 标志、收齐后活跃任务数等 |
| 资源预算常量 | `MAX_REQUEST_HEAD_BYTES = 32 KiB`、`MAX_HEADER_LINE_BYTES = 8 KiB`、`MAX_HEADER_COUNT = 128`、`MAX_RESPONSE_HEAD_BYTES = 64 KiB`、`MAX_CHUNK_LINE_BYTES = 1024`、`MAX_CHUNK_TRAILER_BYTES = 8 KiB`、`COPY_BUFFER_BYTES = 16 KiB`、`UPSTREAM_CONNECT_TIMEOUT = 10s`、`DEFAULT_GATEWAY_DRAIN_BUDGET = 100ms`、`DEFAULT_GATEWAY_HARD_CUTOFF = 120ms` |

### `tcp`

| 接口 | 说明 |
|---|---|
| `TcpEntryResolver` trait | `resolve_entry(node_ref, service_id) -> TcpRedirectFuture`：返回分配端口 u16（而非任意 Location 字符串）；实现方（daemon）执行映射查询与入口门禁，解析只读、不创建监听器/不改变映射 |
| `TcpRedirectError` | `Unauthorized`（撤销/改私有/投影不再共享）、`NotFound`（node_ref/条目/映射不存在）、`Unavailable`（映射非 active/无端口、会话或协议未就绪、通道不可用） |
| `TcpRedirectFuture` | `Pin<Box<dyn Future<Output = Result<u16, TcpRedirectError>> + Send + 'a>>` |

### `pool`

| 接口/常量 | 说明 |
|---|---|
| `UpstreamPool<S>` | 按 `PoolKey` 隔离的上游连接池；`new(dialer, limits)` 返回 `Arc` 供两个 runtime 共享全局限额；`acquire(key, validity, on_stale)`、`invalidate_entry(entry_id)`、`stop()`、`spawn_reaper(interval)`、`stats()`、`key_stats(key)` |
| `PoolKey` / `CallerDomain` | 池身份：服务条目 ID + 不可复用登记权威（`host:port`）+ 调用方安全域；`CallerDomain::Local` 为本机网关域，`Owner { peer_node_id, grant_epoch, session_generation }` 为 CAB-014 owner 启用预留维度 |
| `PoolLimits` | 冻结初值（非 SLA）：每服务在途 16/空闲 2，全局在途 128/空闲 32，排队每服务 16/全局 128、等待上限 1s，空闲 30s、寿命 5min；零值回退默认，每服务上限钳制到全局 |
| `Lease<S>` | 一次一连接的在途租约；`stream_mut()` 供本次请求使用，`mark_clean()` 显式确认事务干净后才允许还池，drop 默认关闭 |
| `AcquireError` | `PoolFull`/`WaitTimeout`/`Stopped`（调用方映射 503）、`InvalidKey`（重新解析路由）、`Stale`（单次重选预算耗尽，可回退池外新建）、`Dial(io::Error)`（沿用既有建连失败映射） |
| `UpstreamDialer<S>` / `DialFuture<S>` | 注入拨号闭包，返回装箱 future；建连截止（本机 10s、owner 5s）由拨号方持有 |
| 默认常量 | `DEFAULT_PER_SERVICE_IN_FLIGHT`、`DEFAULT_PER_SERVICE_IDLE`、`DEFAULT_GLOBAL_IN_FLIGHT`、`DEFAULT_GLOBAL_IDLE`、`DEFAULT_PER_SERVICE_QUEUED`、`DEFAULT_GLOBAL_QUEUED`、`DEFAULT_WAIT_BUDGET`、`DEFAULT_IDLE_TIMEOUT`、`DEFAULT_CONNECTION_LIFETIME`、`DEFAULT_REAP_INTERVAL` |

### `lifecycle`

| 接口 | 说明 |
|---|---|
| `StopCoordinator` | 进程级唯一 `T0` 与首因（`OnceLock`）、原子失败位累积、线程退出标志、活动任务计数、可注入信号检查；`request_stop`、`observe_signal`、`observe_stop`、`mark_failure*`、`thread_exited`、任务计数与期限查询 |
| `StopCause` / `StopRecord` / `SignalCheck` | 停止原因（Signal、AdminFailure、StartupFailure、GatewayFailed、GatewayPanic、ControlLost、ThreadExitedUnexpected 等）与记录 |
| 期限常量 | `GATEWAY_DRAIN_BUDGET = 100ms`、`DRAIN_HARD_DEADLINE = 120ms`、`THREAD_TARGET = 160ms`、`TOTAL_SHUTDOWN_BUDGET = 200ms` |
| 期限/评估函数 | `drain_deadline_for`、`task_collection_deadline_for`、`thread_target_for`、`total_deadline_for`、`deadline_exceeded`、`elapsed_since`、`assess_completion_times`、`TimelineOverruns` |
| 失败位常量 | `FAILURE_ADMIN`、`FAILURE_LISTENER`、`FAILURE_PANIC`、`FAILURE_THREAD_EXIT`、`FAILURE_CONTROL_LOST`、`FAILURE_STARTUP`、`FAILURE_DRAIN_TIMEOUT`、`FAILURE_TASKS_ABORTED`、`FAILURE_TASK_COLLECT_TIMEOUT`、`FAILURE_THREAD_TARGET`、`FAILURE_TOTAL_BUDGET`、`FAILURE_TASK_PANIC`、`FAILURE_TASKS_REMAIN`、`FAILURE_LOG_FLUSH`、`FAILURE_CLEANUP`、`FAILURE_TASK_UNEXPECTED_CANCEL` |

## 行为契约摘要

- **路径与路由**：公开前缀 `/api`；`/api` 映射服务路径 `/`；路径不合规、含 `#` 片段或非法 `%`/点段/反斜杠 → 400 且不连接上游；未命中、禁用组、`/api` 外路径 → 404；保留目录路径优先于任何服务 endpoint，非 GET → 405（带 `Allow: GET`）；`/api/directory/{node_ref}` → 404 JSON；`/api/node:{node_ref}/{path...}` 解析为 `GatewayResolution::NodeRoute`，注册了 `RemoteNodeRouter` 时经 `open_service` 取得业务流并按 403/404/503/502/504 映射失败，未注册时仍返回 501（CAB-014）。
- **入口判定与入站认证**（P5，默认关闭）：未注入 `CredentialValidator` 时不做任何入站校验（可信网络前提，既有行为不变）。注入后每个请求（含 keep-alive 复用连接上的后续请求）先过共享入口判定：有界目标校验先于判定（畸形目标仍按原 400/431/505）；首连 `?token=<凭据>` 全部有效才放行并回 `Set-Cookie: nexcab_gateway_token=<凭据>; Path=/; HttpOnly`，后续请求读同名 cookie；缺失/无效凭据统一 401（固定 body `unauthorized\n`、`Cache-Control: no-store`、`Connection: close`，不曝凭据状态、无质询头），拒绝发生在路由/上游拨号/节点通道/映射查询之前。凭据为配置驱动（无进程内运行期撤销集），撤销经改配置并重启生效。凭据不越边界：`token` 参数从路由目标剥离（本机上游与跨节点通道均不见），网关 cookie 从转发头剥离（业务 cookie 与 `Authorization` 原样保留），上游响应中同名 `Set-Cookie` 被移除以防覆盖会话 cookie，判定与拒绝均不记录凭据值。
- **`/tcp/` 跳转族**：在 `/api` 服务路由之前按原始路径评估，查询串忽略、不解码/不归一；`/tcp/{service_id}` 仅启用组、原始精确 `entry_id`、`tcp_port` 条目返回 302 到 `http://<upstream-authority>/`（IPv6 括号形式、主机名保留声明值；空 body、`Connection: close`），禁用/非 `tcp_port`/不存在 404；`/tcp/node:{node_ref}/{service_id}` 未注入解析器 501 `tcp entry is not implemented`，注入后按 `TcpRedirectError` 映射 302（`http://127.0.0.1:<assigned_port>/`）/403/404/503；`node_ref` 形状非法 400、缺分隔符/空 `service_id` 404、非 GET 405（`Allow: GET`）；非回环来源客户端访问任一 `/tcp/` 跳转统一返回 403（无 `Location`，不查询映射或解析器），避免把局域网浏览器误导到客户端回环；不转发字节、不创建监听器、不改变映射、不触发分配重试。跨节点通道默认 60 秒无进展超时（`RemoteNodeRouter` 入口等待响应、owner `OwnerForwardPolicy` 上游转发与连接 5 秒超时）：发头前超时 504，发头后响应体仅断流；持续分块进展刷新计时。owner 建连超时默认 5 秒：超时映射 504、连接拒绝 502（本机 CAB-008 维持 10 秒与 502）。
- **HTTP 分帧与边界**：支持 HTTP/1.1 与 1.0；`Content-Length`、chunked、Until-EOF、HEAD/204/304 语义；拒绝重复/冲突 `Content-Length`（含相同重复、逗号列表、`+` 前缀）、CL 与 TE 并存、多条或非 `chunked` TE、obs-fold、非法头名/控制字符、非法 chunk 行/结束 CRLF、非法 trailers、请求体提前 EOF；请求头超限 431；版本非 1.0/1.1 返回 505；本地错误响应后关闭连接且不再解析剩余字节。
- **流式与全双工**：请求体/响应体按块流式转发并逐块刷新，不整包缓冲；上传与响应并发推进，上游在请求体未传完时提前响应会立即回传、取消剩余上传并关闭客户端连接；实现双向背压；客户端断开或静默上游可取消并回收 upstream 连接。
- **头与连接管理**：剥离逐跳头（`Connection` 及其列名、`Keep-Alive`、`Proxy-*`、`TE`、`Trailer`、`Transfer-Encoding`、`Upgrade`）；`Host` 重写为 upstream 权威地址；`Expect: 100-continue` 由网关应答并从上游请求移除；上游连接一次请求后关闭；满足分帧条件且客户端 keep-alive 时可顺序复用客户端连接。
- **资源与并发**：监听入口与公开 `serve_connection` 共用同一实例并发许可与活跃计数，超限连接立即关闭且不触达 upstream；每连接读写缓冲受 `GatewayLimits` 预算约束；固定头/行/头数/chunk/trailer 上限；上游连接超时 10 秒，无全局读取超时（支持长流）。
- **生命周期**：监听、任务集合与连接停止信号在可展开边界外持有；停止优先于分派，accept 错误走统一收尾；按 `D = min(G + 100ms, T0 + 120ms)` 排空、截止后 abort 并安全收齐至 `T0 + 120ms` 诊断、线程目标 `T0 + 160ms`、总释放 `T0 + 200ms`；panic 路径跳过自然排空直接取消并收齐；统一分类 join 结果（预期取消/意外取消/panic 分离失败位）。
- **上游连接池（核心，未接入生产代理路径）**：每 key = 服务条目 + 登记权威 + 调用方安全域；每连接最多一个在途请求，仅在租约显式 `mark_clean` 且 key 仍有效、空闲预算允许时还池，其余路径（提前响应且上传未确认、`Connection: close`、截断、I/O 错误、失效、停止）一律关闭；排队等待完成后重验有效性；空闲 30s/寿命 5min 由惰性取出检查与后台 reaper 淘汰，超预算时最旧空闲先淘汰；服务变更经 `invalidate_entry` 立即关闭空闲并拒收在途归还；acquire 内陈旧空闲项至多重选一次（共用调用方截止，不依赖 HTTP 方法推断），第二个陈旧项耗尽预算返回 `Stale`；`stop()` 按进程级 T0 立即清空闲、取消排队、拒绝新 acquire、停止后归还不入池；池自身不持有时钟、不延长共享预算。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出与公共常量/函数重导出 |
| [`src/auth.rs`](src/auth.rs) | 共享入口判定、`?token=` 提取与查询剥离、网关 cookie 读取/剥离/种植、`CredentialValidator` 注入点 |
| [`src/mapping.rs`](src/mapping.rs) | 原始目标解析、公开路径分类、`/tcp/` 族分类与本地跳转解析、精确/前缀路由映射、目录 JSON 渲染 |
| [`src/lifecycle.rs`](src/lifecycle.rs) | `StopCoordinator`、首因/T0、失败位、绝对期限与完成时刻评估 |
| [`src/pool.rs`](src/pool.rs) | 上游连接池核心：身份 key、限额与排队票据（RAII，镜像调用预算）、还池/关闭判定、失效、单次重选预算、T0 停止、reaper 与统计 |
| [`src/server.rs`](src/server.rs) | HTTP 解析/转发/全双工/背压/取消/预算、`/tcp/` 302/错误响应渲染与 `TcpEntryResolver` 注入、`GatewayServer`、`GatewayListener` 生命周期收尾（join 分类、最终收齐超限、退出守卫与模拟注入） |
| [`src/tcp.rs`](src/tcp.rs) | `TcpEntryResolver`/`TcpRedirectError`/`TcpRedirectFuture` 远程解析钩子 |
| [`tests/http_gateway.rs`](tests/http_gateway.rs) | 真实 TCP 集成测试：映射与编码路径、流式双向、取消与恢复、方法/头/HEAD、keep-alive、保留目录、禁用组、Until-EOF、非法路径零上游 accept、请求/响应消息边界、chunked trailers、全双工提前响应、双向慢端背压（32 MiB）、静默上游取消、同实例恢复、并发/缓冲预算、错误后连接关闭、单响应头竞争、公开/监听共享预算 |
| [`tests/tcp_entry.rs`](tests/tcp_entry.rs) | `/tcp/` 真实 TCP 集成测试：本地 302/404/405、禁用组与非 `tcp_port`、IPv6/主机名 Location、含斜杠 service_id 与查询串忽略、保留前缀优先与形状错误 400/404、远程无解析器 501、注入解析器的 302 与 403/404/503 映射、302 头与空 body、错误连接关闭、`/api` 与网关外表面不变 |
| [`tests/upstream_pool.rs`](tests/upstream_pool.rs) | 连接池隔离实验：编号回环上游 fixture（accept 编号、按连接记录请求与关闭），由上游连接编号证明复用与隔离——同 key 顺序复用、跨条目/权威/安全域隔离、在途上限排队后复用空闲、池满/等待超时 503 族、空闲/寿命淘汰与最旧先淘汰、全局空闲上限、服务变更失效、陈旧单次重选与预算耗尽、脏关闭不重放、T0 停止、排队票据取消释放、全局在途共享 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `nexcab-core`、`tokio 1.54`（`io-util`/`macros`/`net`/`rt`/`sync`/`time`，测试另用 `rt-multi-thread`）；不依赖 SQLite/daemon |

## 上下游依赖关系

- **依赖**：`nexcab-core`（`RouteSnapshot`、`RouteMatch`、`Upstream`、`EndpointType`、`validate_http_path`）与 `tokio 1.54`。
- **上游调用方**：`nexcab-daemon::gateway`（`RegistryRouteSource` 实现 `SnapshotProvider`，`GatewayService` 在专用线程运行 `GatewayListener`）与 `nexcab-daemon::app`（停止协调器、分阶段收尾）。
- **不依赖**：`nexcab-platform`、`nexcab-protocol`、`nexcab-transport`、`nexcab-client`、`nexcab-cli`、`nexcab-daemon`；本 crate 不读取 TOML、不查询 SQLite、不查询 DNS 超时之外的持久状态。

## 已实现功能

- 精确/前缀路由匹配与四项 CAB-008 路径映射契约、原始编码路径与保留路径处理。
- P5 上游连接池核心（`pool`）：完整身份隔离、冻结限额与排队票据、还池/关闭判定、空闲/寿命/最旧先淘汰、服务变更失效、单次重选预算、T0 停止与 reaper；隔离实验以编号上游 fixture 证明复用与隔离（`tests/upstream_pool.rs` 16 例）与核心单测（`pool::tests` 4 例）。
- 本地目录 JSON（仅启用服务组、确定性排序、不含 upstream）。
- `/tcp/` 保留路径族：原始路径分类、本地 `tcp_port` 条目 302 跳转（只读快照）、远程解析钩子与 302/403/404/503/501 映射、非 GET 405 与形状错误 400/404。
- HTTP/1.1/1.0 请求解析、响应生成、分帧校验与错误分类（400/404/405/431/501/502/505）。
- 双向流式转发、全双工上传与响应并发、客户端提前断开/静默上游取消回收、慢端背压、keep-alive 顺序复用。
- 并发连接与缓冲预算、头部/chunk/trailer 预算、上游连接超时。
- 上游中断后同实例恢复；错误后连接关闭且不解析剩余正文；trailers 原样转发且 `Trailer` 声明头剥离；上传失败与提前响应竞争只写一个响应头。
- `GatewayListener` 受控监听生命周期、共享 `StopCoordinator` 绝对期限排空/中止/安全收齐与 join 结果分类，兼容旧 `serve_listener`/`serve_listener_with_policy` 包装。
- 本机 WebSocket 数据面：`Upgrade: websocket` 候选握手（RFC 6455 校验与 `Sec-WebSocket-Accept` 计算）、条目级启用门槛（501）、Origin/子协议策略（403）、畸形候选 400、上游 `101` 异常 502、握手期限 504、准入上限 503；提交后透明有界中继、Ping/Pong/Close/分帧透传、停止/无进展/登记项撤下拆除（best-effort 1001 Close，绝不使用保留码 1006）；`WsEntrySessions` 会话表由 daemon 接到登记提交路径，登记项删除/禁用/改私有/撤策略即关闭对应双端（裁决 D）；自动化测试见 `tests/ws_local_data_plane.rs` 与 `nexcab-daemon` 的 `../daemon/tests/ws_local_e2e.rs`（真实 daemon 端到端）。
- 跨节点 WebSocket 升级（P5 W2）：`/api/node:` 路由上的 `Upgrade: websocket` 候选经 `RemoteNodeRouter::open_service_ws` 打开 owner 业务流（会话未协商 `websocket:1` 时 501，普通调用零字节；owner 拒绝 `not_implemented` 映射 501、`Overloaded` 503、握手期限 504），入口转发客户端握手（含客户端 `Sec-WebSocket-Key`，accept 值端到端一致）、校验 owner `101` 后提交并透明中继；owner 侧由 `nexcab-daemon::invoke` 的 WS 线形式准入（`service.invoke` `ws:` 前缀 + `upgrade` 与 `service.accept {upgrade:"websocket"}` 显式确认）；owner 是 WS 事务 HTTP 映射的权威，其 400/403/501/502/503/504 错误状态透传给客户端（不统一折叠为 502），入口仅在通道损坏或 `101` 校验失败时返 502；owner 侧活跃跨节点 WS 会话登记在网关 `WsEntrySessions` 表（daemon 把同一张表接到 `ServiceRegistry` 与 `InvocationCoordinator`），登记项被删除/禁用/改私有/撤下 WS 策略时经裁决 D 关闭双端（握手在途取消、不提交 `101`，已提交会话 best-effort 1001 Close）；自动化测试见 `nexcab-daemon` 的 `crates/daemon/tests/invoke_gateway.rs`（跨节点端到端与混版矩阵逐格）、`invoke_websocket.rs`（owner 准入）与 `ws_cross_daemon_e2e.rs`（真实双 daemon、真实 russh SSH 通道端到端）。
- 自动化测试覆盖 H1 四个映射用例与 H2 精确/前缀重叠双序（后者在 `nexcab-daemon` 的 `gateway_service` 测试中）。
- 入口判定与入站凭据认证（P5 CAB-008/014）：缺失/错误/有效凭据、keep-alive 后续请求重验、token→cookie 流程、凭据不进入业务上游/节点通道/错误体、业务 `Authorization` 与业务 cookie 保留、`/tcp/` 族先判定后分类、畸形目标保持原 400；`tests/gateway_auth.rs` 真实 TCP 集成验证，默认关闭路径由既有套件回归。凭据存储为配置驱动（`from_config`/`token_count`），无运行期撤销 API 与撤销测试。

## 部分实现 / 原型 / 未实现项

- **入站仅明文 HTTP/1.0/1.1**：不支持入站 TLS 终止、HTTP/2、代理认证、请求/响应压缩变换；WebSocket 数据面覆盖本机条目与跨节点升级（P5 W2，需会话协商 `websocket:1` 与 owner 条目启用），WS 专属限额的数值裁决待主契约裁决；上游侧 `https://` TLS 拨号已实现（见 `tls` 模块）。
- **连接池尚未接入生产代理路径**：`pool` 为隔离验证完成的核心模块；按 P5 裁决 C「先隔离验证再独立启用」，接入 `proxy_service_*` 与 Hyper HTTP/1 适配的多请求复用改造（含逐请求 trailer 捕获重绑定）是独立启用步骤，须先经独立评审与负责人核验；未接入前生产路径仍为每请求独立拨号并发送 `Connection: close`。业务流（跨节点 SSH 通道）按契约绝不入池。
- **跨节点与后续能力边界**：`/api/node:` 的入口路由与 owner 侧 HTTP 管线由 `nexcab-daemon::invoke` 接入（CAB-014），拒绝码映射 403/404/503/502/504；`/api/directory/{node_ref}` 仅返回 404（CAB-012）；不按健康状态拦截（CAB-013）；撤销宽限期由 daemon 层实现（CAB-015）；TCP 监听/转发/端口分配在 `nexcab-daemon`（CAB-016），本 crate 仅提供 `/tcp/` 跳转分类与重定向，远程解析需注入 `TcpEntryResolver`（未注入 501）。
- **入站认证边界**：默认不做入站校验（可信网络前提）；开启后凭据为配置驱动（daemon 注入的存储持有配置令牌集）：撤销经改配置并重启生效（持久路径），无进程内运行期撤销集，管理面撤销命令与凭据签发/轮换工具尚未提供；LAN 来源 ACL 与认证共用同一入口判定上下文（`EntryContext.peer`），来源规则由访问控制工作项贡献；401 质询方案（`WWW-Authenticate`）未定义，当前不发送质询头。
- **消息边界仅定向补证**：已覆盖契约内的分帧/头/chunk/trailer/提前 EOF/竞争边界，但未进行完整漏洞挖掘或请求走私审计，不代表全面安全签署。
- **性能未测量**：无吞吐、尾延迟、连接数或 24 小时稳定性基准；请求/响应体无总字节上限（流式有界缓冲设计，但不拒绝超大流）。

## 测试

`cargo test --locked -p nexcab-gateway`

连接池定向：`cargo test --locked -p nexcab-gateway --test upstream_pool`（隔离实验）与 `cargo test --locked -p nexcab-gateway pool::tests`（核心单测）。

## 已知限制

- 请求/响应头与 chunk/trailer 受固定预算限制；请求/响应体本身不设总大小上限，长流会持续占用连接与上游资源，资源上限见 `GatewayLimits`。
- 上游连接超时固定 10 秒；没有全局读取/idle 超时；不提供重试、熔断或背压外的流量整形。
- 每个 upstream 连接只服务一次请求（发送 `Connection: close`）；无连接池。
- 不支持 HTTP 流水线；响应等待期间客户端提前发送的数据只保存在有界缓冲，超出预算按断开处理。
- 保留路径按原始路径字符串判定，不做规范化；`%64irectory` 等编码形式按普通服务路径处理。
- 错误响应会关闭当前客户端连接（包括 404/405 等），不保持 keep-alive。

## 相关文档

- [快速开始](../../README.md)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [HTTP 网关路径与映射契约](../../.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)
- [HTTP 路径注册与路由](../../.agents/notes/decisions/2026-12-14-HTTP路径注册与路由.md)
- [CAB-008 停止与线程退出协调方案](../../docs/architecture/2026-12-14-停止与线程退出协调方案.md)
- [CAB-008 监听契约](../../docs/architecture/2026-12-14-本机HTTP监听契约.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
