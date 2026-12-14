# nexcab-client

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`，文档整理时 main HEAD `9a34deccf0b3ba54e59c94aeb289e0f670c613c4`（2026-12-14）。Linux 实际测试通过；Windows 目标仅编译链接，真机运行未验证。

## 职责与边界

`nexcab-client` 是本机管理面的同步客户端库：连接 `nexcab-daemon` 的管理端点，按管理协议 1.1 发送请求、解码响应，并把失败分为“守护进程未启动”“管理协议版本不兼容”和“其他请求失败”三类，供 `nexcab` CLI 映射为独立退出码。

边界之外：本 crate 不做命令行解析/输出格式（`nexcab-cli`）、不实现管理服务端（`nexcab-daemon::admin`）、不实现 IPC 传输与端点解析（`nexcab-platform`）、不定义协议消息类型（`nexcab-protocol`），也不访问 HTTP 网关或节点传输。

## 适用场景与调用方式

- `nexcab` CLI 每次命令调用通过 `AdminClient::connect` 连接当前用户的默认管理端点，发送一个请求并读取一个响应；
- 集成测试和工具脚本需要以编程方式查询状态或管理本机服务时可复用这些方法。

```rust
use nexcab_client::AdminClient;
use nexcab_platform::AdminEndpoint;

let endpoint = AdminEndpoint::default_for_user().expect("resolve admin endpoint");
let mut client = AdminClient::connect(&endpoint).expect("connect to daemon");
let status = client.status().expect("query status");
println!(
    "software={} node_id={} schema_version={}",
    status.software_version, status.node_id, status.schema_version
);
```

## 主要公开接口

| 接口 | 说明 |
|---|---|
| `AdminClient::connect(&AdminEndpoint)` | 连接本机管理端点；未运行返回 `AdminError::Ipc(IpcError::NotRunning)`，权限被拒返回 `IpcError::AccessDenied` |
| `AdminClient::request(AdminRequestBody)` | 编码 `AdminRequest`（协议 `1.1`）、写入一帧、读取一帧响应并解释；单次调用对应一个请求，不自动重试或重连 |
| `ping()` | 发送 `Ping`，要求 `Pong` |
| `status()` | 发送 `Status`，返回 `DaemonStatus { software_version, node_id, schema_version }` |
| `service_add(group_id, toml)` / `service_update(group_id, toml)` | 从 TOML 内容新增/替换服务组，返回 `ServiceChange` |
| `service_remove(group_id)` / `service_enable(group_id)` / `service_disable(group_id)` | 删除/启用/禁用服务组 |
| `service_list()` / `service_show(group_id)` | 读取当前快照的服务列表/单组视图，返回 `ServiceListResult` / `ServiceShowResult` |
| `reload()` | 请求守护进程从磁盘重载全部服务文件 |
| `AdminError` | `Ipc`、`Frame`、`ConnectionClosed`、`Decode`、`Encode`、`IncompatibleVersion { client, daemon }`、`ServerError { code, message }`、`UnexpectedResponse` |

协议与字段语义见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。`AdminClient::interpret` 的版本判断：

- 响应信封 `protocol.major` 与客户端 `1` 不同，或服务端返回 `AdminErrorCode::IncompatibleVersion` 时，返回 `AdminError::IncompatibleVersion`；
- 其他服务端错误响应返回 `AdminError::ServerError { code, message }`，保留稳定错误码（如 `invalid_service`、`service_conflict`、`reload_required`、`response_too_large`、`unsupported_request`）；
- 响应类型与请求不匹配返回 `UnexpectedResponse`；连接在响应前关闭返回 `ConnectionClosed`。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 全部实现：`AdminError`、`AdminClient` 连接/请求/解释逻辑、`ping`/`status`/服务 CRUD/`reload` 包装方法 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `nexcab-platform`、`nexcab-protocol`；无测试依赖 |

实现要点：

- 请求固定以 `ADMIN_PROTOCOL_VERSION`（`1.1`）编码；依赖服务端按同 major 协商较小 minor 并正确拒绝不支持的请求。
- 每次 `request` 使用同一条 `IpcStream` 完成一次写帧与一次读帧；连接在多次请求间保持，但本 crate 不提供重连或并发复用封装。
- 帧编解码直接调用 `nexcab_protocol::frame::{read_frame, write_frame}`，因此受 64 KiB 管理帧上限约束。
- 该 crate 不持有守护进程地址配置，端点总是由调用方传入；CLI 使用 `AdminEndpoint::default_for_user()`。

## 上下游依赖关系

- **依赖**：`nexcab-platform`（`AdminEndpoint`、`IpcError`、`IpcStream`）、`nexcab-protocol`（管理协议与帧）。
- **上游调用方**：`nexcab-cli`（唯一生产调用方，负责命令解析与输出/退出码）；`nexcab-daemon` 开发依赖本 crate 用于部分集成测试。
- **不依赖**：`nexcab-core`、`nexcab-transport`、`nexcab-gateway`、`nexcab-daemon`（生产依赖中不包含 daemon）。客户端只发管理请求，不直接访问 SQLite、服务文件或网关。

## 已实现功能

- 连接本机管理端点并发送/接收有界管理帧。
- 管理协议 1.1 的 `ping`、`status`、`service_add`/`update`/`remove`/`enable`/`disable`/`list`/`show`、`reload` 全部请求方法与结果提取。
- 错误分类：未启动（`Ipc(NotRunning)`）、版本不兼容（`IncompatibleVersion`）、服务端结构化错误（`ServerError`）与帧/编解码/连接关闭错误。
- 响应信封锁与错误响应解释，确保大错误可由服务端回退为固定短消息后仍被客户端正确解析。

## 部分实现 / 原型 / 未实现项

- 本 crate 自身**没有单元或集成测试**（`cargo test -p nexcab-client --locked` 运行 0 项）；行为由 `nexcab-cli` 的 15 项集成测试与 `nexcab-daemon` 的管理测试间接覆盖。CLI 测试中仅 4 项经过真实 `AdminServer`，6 项以假 `UnixListener` 模拟协议响应，3 项为无服务/端点不可用，2 项为不连接服务端的纯参数测试；daemon 管理测试也包含真实服务端与模拟端点场景。这不是协议未完成，但间接覆盖不等同于客户端对真实服务端的全量验证。
- 不包含异步客户端或连接池；没有请求超时/重试/断线自动重连，阻塞 I/O 直接沿用平台 IPC 流。
- 不支持管理协议 1.0 的显式 minor 协商参数（固定宣告 `1.1`，由服务端处理兼容性）；不提供原始请求/响应透传接口（`request` 返回响应体，不暴露响应信封）。
- 不处理 CLI 输出格式、退出码或文件读取（`service add/update` 的文件读取在 `nexcab-cli` 完成）。
- 不管理端点发现来源（`--home` 只影响 `nexcabd`，客户端仍按 `AdminEndpoint::default_for_user` 或测试传入端点）。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-client --locked
```

- 本 crate 0 项测试。相关间接覆盖：
  - `nexcab-cli` 集成测试（均 Unix 条件测试、启动 `nexcab` 子进程）：`status_cli` 11 项中 1 项经真实 `AdminServer`、6 项用 `UnixListener` 返回模拟协议响应/断开（覆盖客户端编解码与错误分类，不是真实服务端）、3 项覆盖无服务/残留 socket/缺 `XDG_RUNTIME_DIR` 的端点连接或解析失败、1 项纯参数；`service_cli` 4 项中 3 项经真实 `AdminServer` + `ServiceRegistry`、1 项纯参数且不连接服务端。即 15 项中仅 4 项经过真实服务端（`status_cli` 1 + `service_cli` 3）；
  - `nexcab-daemon` 的 `admin_ipc`、`admin_ipc_local`、`admin_services`、`admin_daemon_e2e` 等测试把本 crate 作为开发依赖，部分连接真实 `AdminServer`/守护进程，部分连接模拟端点；它们主要验证服务端多请求循环与错误码映射，不能整体计为客户端全量真实服务验证。
- Linux：在 CAB-008 基线 `4404bd2` 上相关测试全部通过（workspace 316/316，见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 目标：仅编译链接通过；`nexcab-cli` 的 Unix 集成测试在 Windows 下为空测试，Windows 真机 CLI/客户端运行未验证。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证。

## 已知限制

- 每次请求只发送一个管理帧并读取一个响应；服务端连接关闭、截断帧或超限帧以 `Frame`/`ConnectionClosed` 返回，调用方需自行决定是否重试。
- 不提供超时控制；底层平台 IPC 连接/读写可能阻塞（Unix 管理服务端已有停止感知，但客户端同步调用不带截止时间）。
- 服务文件内容由调用方读取并作为字符串传入，最大受 64 KiB 管理帧限制；超长 TOML 会由帧层或服务端拒绝。
- 错误消息随服务端返回；超长错误消息会被服务端整体替换为固定短文本，客户端需以错误码为准。
- 管理协议仅面向本机；不提供远程连接、TLS 或认证凭据传递。

## 相关文档

- [工作区总览](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- CAB-006 实施报告（本机工作记录，不随仓库发布）
- CAB-007 实施报告（本机工作记录，不随仓库发布）
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
