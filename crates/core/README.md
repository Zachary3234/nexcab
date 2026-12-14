# nexcab-core

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`，文档整理时 main HEAD `9a34deccf0b3ba54e59c94aeb289e0f670c613c4`（2026-12-14）。Linux 实际测试通过；Windows 目标仅编译链接，真机运行未验证。

## 职责与边界

`nexcab-core` 是 NexCab 的纯领域模型 crate，不依赖任何第三方库，也不接触文件系统、网络、SQLite、Tokio 或传输协议。CAB-008 已验收范围内，它负责：

- 服务组 `ServiceGroup` 与服务项 `ServiceEntry` 的字段结构、单组校验与跨组不变量校验；
- 可见性、端点类型、健康检查声明与上游地址的解析和校验；
- HTTP 路径、服务组 ID 等跨模块共用的原始语法校验；
- 精确/前缀 HTTP 端点重叠判定；
- 由全部服务组构建的确定性、不可变路由快照 `RouteSnapshot`，以及本地 HTTP 路径匹配 `match_http`。

边界之外：节点身份、节点关系（inbound/outbound）、授权与目录聚合属于 CAB-009 及后续任务，当前尚未建模；健康探针执行属于 CAB-013；TCP 监听与端口分配属于 CAB-016；网关转发、存储和管理协议分别由 `nexcab-gateway`、`nexcab-daemon`、`nexcab-protocol` 实现。本 crate 不做 I/O，也不保存任何运行时状态。

## 适用场景与调用方式

在以下场景直接依赖本 crate：

- 需要校验服务配置或构造 `RouteSnapshot` 的适配层（`nexcab-daemon::services`）；
- 需要按原始路径匹配 HTTP 服务或生成目录 JSON 的网关层（`nexcab-gateway`）；
- 需要复用同一套路径/上游/组 ID 规则的测试与工具。

```rust
use nexcab_core::{EndpointType, RouteSnapshot, Upstream, validate_http_path};

// Shared raw path validation: no percent-decoding, dot-segment removal, or backslashes.
validate_http_path("/ollama/v1/models").expect("valid path");

// HTTP upstreams keep the difference between no path and an explicit root path.
let no_path = Upstream::parse("127.0.0.1:8080", EndpointType::HttpPath, "api")
    .expect("valid upstream");
let root = Upstream::parse("http://127.0.0.1:8080/", EndpointType::HttpPath, "api")
    .expect("valid upstream");
assert_eq!(no_path.path(), None);
assert_eq!(root.path(), Some("/"));

// Snapshots are built once, validated, sorted, and read without I/O.
let snapshot = RouteSnapshot::build(1, Vec::new()).expect("valid snapshot");
assert!(snapshot.match_http("/api").is_none());
```

## 主要公开接口

| 接口 | 说明 |
|---|---|
| `Visibility` | `local` / `shared` 可见性；`parse` 与 `as_str` 使用规范小写名称 |
| `EndpointType` | `http_path` / `tcp_port` 端点类型 |
| `HealthCheck` | `Http { path }`、`Tcp { port, payload }` 声明；`validate` 仅校验声明，不执行探测 |
| `Upstream` | `parse(raw, endpoint_type, entry_id)`、`display()`、`host()`、`port()`、`path()`；HTTP 保留无路径与显式 `/` 的区别，TCP 仅接受回环裸 `host:port` |
| `validate_http_path` | 共享路径语法：以 `/` 开头、长度 ≤4096 字节、无空白/控制字符/`?`/`#`/反斜杠/点段，`%` 后必须有两个 ASCII 十六进制数字 |
| `validate_group_id` | 服务组 ID：1..=250 字节 ASCII 字母数字及 `-_.`，首字节字母数字，不以 `.` 结尾，拒绝 Windows 保留设备名首段 |
| `ServiceEntry` / `ServiceGroup` | 字段结构、`validate()`、`effective_visibility()`、`effective_health_check()` |
| `http_endpoints_overlap` | 精确/前缀 URL 匹配集合是否相交 |
| `ValidationError` | 组 ID、条目 ID、字段、可见性、端点类型、上游、健康检查、重复与端点冲突等校验错误 |
| `RouteSnapshot` | `build(version, groups)`、`version()`、`groups()`、`group(id)`、`iter_entries()`、`match_http(path)` |
| `RouteMatch<'a>` | 匹配结果：所属组、条目、注册 endpoint 与是否前缀匹配 |

`RouteSnapshot::build` 会对组和条目按 ID 升序排序，并执行全局校验：组 ID 大小写不敏感碰撞、条目 ID 全局唯一、任意两个 HTTP endpoint（含禁用组）匹配集合不得相交、所有字段合法性。校验失败不修改输入。`match_http` 忽略查询串与片段、跳过禁用组、按原始路径比较，不进行百分号解码或路径规范化。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 全部领域类型、常量（`MAX_ID_BYTES`、`MAX_GROUP_ID_BYTES`、`MAX_NAME_BYTES`、`MAX_ENDPOINT_BYTES`、`MAX_HEALTH_PAYLOAD_BYTES`）、校验函数、`Upstream` 解析、`RouteSnapshot` 构建与匹配，以及 16 项单元测试 |
| [`Cargo.toml`](Cargo.toml) | 包元数据；无任何依赖 |

关键实现细节：

- 上游解析只接受 `http://`；带路径的 HTTP 上游必须使用 `http://host:port/path` 形式，拒绝查询/片段/空白/控制字符；主机名按标签长度与首尾 `-` 校验，拒绝未指定地址 `0.0.0.0`/`::`，端口限制 1..=65535。
- `tcp_port` 上游拒绝 scheme 与路径，只接受 `127.0.0.0/8`、`[::1]` 或 `localhost` 的回环 `host:port`；`tcp_port` 条目禁止声明 `endpoint` 与 `auth`。
- HTTP 重叠规则：不以 `/` 结尾的 endpoint 为精确匹配，以 `/` 结尾为前缀匹配；精确 `/v1` 与前缀 `/v1/` 不重叠，精确 `/v1/models` 与前缀 `/v1/` 重叠，根前缀 `/` 与任意绝对路径重叠。
- `ServiceGroup::validate` 只检查单组不变量（非空条目、组内条目 ID 唯一）；跨组条目 ID 唯一、组 ID 大小写碰撞与端点冲突只在 `RouteSnapshot::build` 中检查。

## 上下游依赖关系

- **依赖**：无外部或工作区依赖（仅 Rust 标准库）。
- **上游调用方**：`nexcab-daemon::services` 使用本 crate 做 TOML 解析后的领域校验、快照构建与版本发布；`nexcab-gateway::mapping` 使用 `RouteSnapshot`、`RouteMatch`、`Upstream`、`EndpointType` 和 `validate_http_path` 做路由匹配与映射；`nexcab-protocol` 的节点消息校验有独立的协议层路径规则，不反向依赖本 crate。
- **不依赖**：`nexcab-protocol`、`nexcab-platform`、`nexcab-transport`、`nexcab-daemon`、`nexcab-gateway`。该方向保证核心模型保持纯内存且可独立测试。

## 已实现功能

- 服务组/条目结构与校验，组默认可见性与健康检查的条目级覆盖解析（`effective_*`）。
- HTTP/TCP 端点类型与上游解析规则。
- 共享 HTTP 路径与跨平台组 ID 校验规则（含 Windows 保留设备名与大小写碰撞防护）。
- HTTP 精确/前缀重叠判定、完整快照构建（确定性排序、全局唯一性与冲突检测）。
- 本地 `match_http` 路由匹配与 `RouteMatch` 输出，供网关和查询路径复用。

## 部分实现 / 原型 / 未实现项

- `HealthCheck` 仅完成声明解析与校验；主动 HTTP/TCP 探测、过期报告和健康状态过滤属于 CAB-013，尚未实现。
- `EndpointType::TcpPort` 在模型与校验中已支持，但 TCP 监听、自动端口分配与转发属于 CAB-016，当前没有对应数据面实现。
- `Visibility` 与 `auth` 字段可在服务模型中声明和校验，但节点关系、授权判定、远程目录与跨节点可见性属于 CAB-009～CAB-015，当前不存在相应实现。
- 节点（Node）、关系（Relation）等设计书概念尚未在本 crate 建模；本 crate 目前只有服务与路由快照领域模型。
- 不支持最长前缀优先：任意重叠 HTTP 端点都会被快照构建拒绝，这是 CAB-007/CAB-008 的既定契约，不属于缺失。
- 路径匹配不做百分号解码、点段归一或斜杠合并；非法路径语法在登记/请求入口即被拒绝。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-core --locked
```

- 单元测试位于 [`src/lib.rs`](src/lib.rs)，共 16 项：可见性与端点类型解析、组 ID 规则、大小写碰撞、上游解析与拒绝矩阵、条目与组校验、有效可见性/健康检查继承、HTTP 重叠矩阵、快照重复与冲突拒绝、排序确定性、精确/前缀/查询/禁用组匹配、根前缀匹配与条目迭代。
- Linux：五项 workspace 检查与 316/316 测试在 CAB-008 实现基线 `4404bd2` 上通过（见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 目标（`x86_64-pc-windows-gnu`）：仅完成 `cargo build` 与 `cargo test --no-run` 编译链接；Windows 真机运行未验证。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证。

## 已知限制

- 单组校验与跨组校验分层：直接调用 `ServiceGroup::validate` 不会检查跨组冲突，必须通过 `RouteSnapshot::build` 获得完整不变量检查。
- `RouteSnapshot::build` 接受空组列表；空快照匹配任何路径均返回 `None`。
- 路径与组 ID 长度上限以字节计；错误消息是面向诊断的英文文本，注册与管理协议层会将其映射为稳定错误码。
- 本 crate 不提供序列化格式；TOML 管理协议和节点 MessagePack 编码分别由 `nexcab-daemon` 与 `nexcab-protocol` 负责。

## 相关文档

- [工作区总览](../../README.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [本机管理协议（服务注册与路由快照语义）](../../docs/api/2026-12-14-本机管理协议.md)
- [本机 HTTP 网关协议（路径映射契约）](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [HTTP 路径注册与路由决策](../../.agents/notes/decisions/2026-12-14-HTTP路径注册与路由.md)
- [HTTP 网关路径与映射契约](../../.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
