# nexcab-client

## 职责与边界

`nexcab-client` 是本机管理面的同步客户端库：连接 `nexcab-daemon` 的管理端点，按当前管理协议 `1.1` 发送请求、解码响应，并把失败分为“守护进程未启动”“管理协议版本不兼容”和“其他请求失败”三类，供 `nexcab` CLI 映射为独立退出码。

边界之外：本 crate 不做命令行解析/输出格式（`nexcab-cli`）、不实现管理服务端（`nexcab-daemon::admin`）、不实现 IPC 传输与端点解析（`nexcab-platform`）、不定义协议消息类型（`nexcab-protocol`），也不访问 HTTP 网关或节点传输。

## 适用场景与调用方式

- `nexcab` CLI 通过 `AdminClient::connect` 连接当前用户的默认管理端点。守护进程根据引用选择节点。服务总览只发一次 `service_catalog` 查询。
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
| `AdminClient::connect_for_process(&AdminEndpoint, expected_pid)`（Windows） | 打开管理连接并核对该管道的服务端 PID，核对失败时关闭连接，不发送管理帧 |
| `AdminClient::request(AdminRequestBody)` | 编码 `AdminRequest`（协议 `ADMIN_PROTOCOL_VERSION`，当前 `1.1`）、写入一帧、读取一帧响应并解释；单次调用对应一个请求，不自动重试或重连 |
| `ping()` | 发送 `Ping`，要求 `Pong` |
| `status()` | 发送 `Status`，返回 `DaemonStatus { software_version, node_id, schema_version }` |
| `service_add(group_id, toml)` / `service_update(group_id, toml)` | `service_add` 按组 ID 新建或整组替换，`service_update` 只替换已存在的组，均返回 `ServiceChange` |
| `service_remove(group_id)` / `service_enable(group_id)` / `service_disable(group_id)` | 删除/启用/禁用服务组 |
| `service_list()` / `service_show(group_id)` | 读取当前快照的服务列表/单组视图，返回 `ServiceListResult` / `ServiceShowResult` |
| `service_catalog(query)` | 管理协议 1.1 的只读服务目录查询，返回 `ServiceCatalog`，支持总览、仅本机、指定节点、组或精确条目 |
| `reload()` | 请求守护进程从磁盘重载全部服务文件 |
| `invite(mode, ttl_secs)` | 签发无来源限制的 v1 邀请，使用管理协议 1.0 定义的 `invite` 请求 |
| `invite_restricted(mode, ttl_secs, cidrs)` | 发送管理协议 1.1 的 `invite_restricted`，返回 v2 邀请与实际签发的规范网段，遇旧 daemon 直接返回版本错误 |
| `node_list()` | 发送 `NodeList`（1.0），返回有有效入网关系的 `NodeSummaryView` 列表 |
| `node_show(peer)` | 发送 `NodeShow { peer }`，返回 `NodeDetailView`。无有效关系返回 `ServerError { code: node_not_found }` |
| `node_alias_show(peer)` | 返回完整节点 ID 与可选别名 |
| `node_alias_set(peer, alias)` / `node_alias_clear(peer)` | 返回完整节点 ID 与设置或清除的别名 |
| `node_address_list(peer)` | 发送 `NodeAddressList { peer }`（1.0 全集），返回 `NodeAddressView { node_id, source, addresses }` |
| `node_address_set(peer, addresses)` | 发送 `NodeAddressSet { peer, addresses }`（1.0 全集），返回提交后的 `NodeAddressView` |
| `node_address_clear(peer)` | 发送 `NodeAddressClear { peer }`（1.0 全集），返回恢复默认后的 `NodeAddressView` |
| `tcp_mapping_list()` | 发送 `TcpMappingList`（1.0 全集），返回按 `(source_node_id, entry_id)` 升序的 `TcpMappingView` 列表 |
| `tcp_mapping_show(source_node_ref, entry_id)` | 发送 `TcpMappingShow`（1.0 全集），返回单条 `TcpMappingView` |
| `tcp_mapping_set_port(source_node_ref, entry_id, port)` | 发送 `TcpMappingSetPort`（1.0 全集），`port` 为线格式 u32（守护进程校验 1..=65535），返回提交后的 `TcpMappingView` |
| `tcp_mapping_set_auto(source_node_ref, entry_id)` | 发送 `TcpMappingSetAuto`（1.0 全集），返回提交后的 `TcpMappingView` |
| `AdminError` | `Ipc`、`Frame`、`ConnectionClosed`、`Decode`、`Encode`、`IncompatibleEnvelope`、`IncompatibleVersion { client, daemon }`、`ServerError { code, message }`、`UnexpectedResponse` |

`peer` 和 `source_node_ref` 接受完整节点 ID、短 ID 前缀、显示名或本机别名。客户端按原文发送引用，由守护进程解析和校验授权。歧义、别名冲突及清除缺失别名分别通过 `ambiguous_node_reference`、`alias_conflict` 和 `alias_not_found` 返回。节点概要和详情均带必填显示名及可选本机别名。

协议与字段语义见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。请求与响应均带外层信封 `nexcab.admin.v1`；`AdminClient::interpret` 的版本判断：

- 响应外层信封不是 `nexcab.admin.v1`（例如重置前的旧平铺响应帧）时，在解码阶段返回 `AdminError::IncompatibleEnvelope`；
- 响应信封 `protocol.major` 与客户端 `1` 不同、响应 minor 低于操作要求或服务端返回 `AdminErrorCode::IncompatibleVersion` 时，返回 `AdminError::IncompatibleVersion`；同 major 但 minor 高于 1 属协议解码错误，返回 `AdminError::Decode`，不做推断；
- 其他服务端错误响应返回 `AdminError::ServerError { code, message }`，保留稳定错误码（如 `invalid_service`、`service_conflict`、`reload_required`、`publication_failed`、`response_too_large`、`unsupported_request` 与 TCP 映射错误码 `invalid_tcp_request`/`tcp_target_not_found`/`tcp_target_not_tcp_port`/`tcp_port_conflict`/`tcp_port_unavailable`/`tcp_pool_exhausted`）；
- 响应类型与请求不匹配返回 `UnexpectedResponse`；连接在响应前关闭返回 `ConnectionClosed`。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 全部实现：`AdminError`、`AdminClient` 连接/请求/解释逻辑、`ping`/`status`/服务 CRUD/`reload`/节点查询与地址维护（`invite`/`link`/`unlink`/`node_list`/`node_show`/`node_alias_*`/`node_address_*`）与 TCP 映射管理（`tcp_mapping_*`）包装方法 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `nexcab-platform`、`nexcab-protocol`；无测试依赖 |

实现要点：

- 请求固定以 `ADMIN_PROTOCOL_VERSION`（`1.1`）编码并包裹在外层信封 `nexcab.admin.v1` 中；响应同样按该信封解码，旧平铺响应帧在解码阶段即为 `IncompatibleEnvelope`。`AdminRequestBody::minimum_minor` 决定响应允许的最低版本。
- 每次 `request` 使用同一条 `IpcStream` 完成一次写帧与一次读帧；连接在多次请求间保持，但本 crate 不提供重连或并发复用封装。
- 帧编解码直接调用 `nexcab_protocol::frame::{read_frame, write_frame}`，因此受 64 KiB 管理帧上限约束。
- 该 crate 不持有守护进程地址配置，端点总是由调用方传入；CLI 使用 `AdminEndpoint::default_for_user()`。

## 上下游依赖关系

- **依赖**：`nexcab-platform`（`AdminEndpoint`、`IpcError`、`IpcStream`）、`nexcab-protocol`（管理协议与帧）。
- **上游调用方**：`nexcab-cli`（唯一生产调用方，负责命令解析与输出/退出码）；`nexcab-daemon` 开发依赖本 crate 用于部分集成测试。
- **不依赖**：`nexcab-core`、`nexcab-transport`、`nexcab-gateway`、`nexcab-daemon`（生产依赖中不包含 daemon）。客户端只发管理请求，不直接访问 SQLite、服务文件或网关。

## 已实现功能

- 连接本机管理端点并发送/接收有界管理帧。
- 管理协议 1.0 全集的 `ping`、`status`、`service_add`/`update`/`remove`/`enable`/`disable`/`list`/`show`、`reload`、`invite`/`link`/`unlink`、只读节点诊断 `node_list`/`node_show`、本机别名操作 `node_alias_show`/`node_alias_set`/`node_alias_clear`、对端拨号地址维护 `node_address_list`/`node_address_set`/`node_address_clear` 与 TCP 映射管理 `tcp_mapping_list`/`tcp_mapping_show`/`tcp_mapping_set_port`/`tcp_mapping_set_auto` 全部请求方法与结果提取。
- 错误分类：未启动（`Ipc(NotRunning)`）、版本不兼容（`IncompatibleVersion`）、服务端结构化错误（`ServerError`）与帧/编解码/连接关闭错误。
- 响应信封锁与错误响应解释，确保大错误可由服务端回退为固定短消息后仍被客户端正确解析。

## 部分实现 / 原型 / 未实现项

- 客户端行为由 [CLI 集成测试](../cli/tests/) 和 [管理端测试](../daemon/tests/) 覆盖，分别使用真实服务端与模拟端点。
- 不包含异步客户端或连接池；没有请求超时/重试/断线自动重连，阻塞 I/O 直接沿用平台 IPC 流。
- 不支持管理协议 minor 协商参数（固定宣告当前 `1.1`，由服务端处理兼容性）；不提供原始请求/响应透传接口（`request` 返回响应体，不暴露响应信封）。
- 不处理 CLI 输出格式、退出码或文件读取（`service add` 的文件读取在 `nexcab-cli` 完成）。
- 不管理端点发现来源（`--home` 只影响 `nexcabd`，客户端仍按 `AdminEndpoint::default_for_user` 或测试传入端点）。

## 测试

`cargo test --locked -p nexcab-client`

## 已知限制

- 每次请求只发送一个管理帧并读取一个响应；服务端连接关闭、截断帧或超限帧以 `Frame`/`ConnectionClosed` 返回，调用方需自行决定是否重试。
- 不提供超时控制；底层平台 IPC 连接/读写可能阻塞（Unix 管理服务端已有停止感知，但客户端同步调用不带截止时间）。
- 服务文件内容由调用方读取并作为字符串传入，最大受 64 KiB 管理帧限制；超长 TOML 会由帧层或服务端拒绝。
- 错误消息随服务端返回；超长错误消息会被服务端整体替换为固定短文本，客户端需以错误码为准。
- 管理协议仅面向本机；不提供远程连接、TLS 或认证凭据传递。

## 相关文档

- [快速开始](../../README.md#快速开始)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [平台验证边界](../../tests/README.md#平台与模拟边界)
