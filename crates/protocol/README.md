# nexcab-protocol

## 职责与边界

`nexcab-protocol` 定义 NexCab 的节点、入网与本机管理三套消息协议及其编码、版本、能力与错误类型：

- **节点协议 1.0**：4 字节大端长度前缀 + MessagePack 负载的有界节点帧；全部 14 类节点消息（`hello`、`session.ready`、`session.heartbeat`、`directory.sync`、`directory.update`、`health.report`、`service.invoke`、`service.accept`、`service.reject`、`relation.revoke`、`unlink.notify`、`tcp.open`、`tcp.accept`、`tcp.reject`）均使用强制显式外信封 `{"envelope":"nexcab.node.v1","message":{"type":"...","body":{...}}}`。
- **入网协议 1.0**：独立 `enrollment` 模块的 7 类 `enroll.*` 控制消息，使用独立外信封 `{"envelope":"nexcab.enroll.v1","message":{"type":"enroll.*","body":{...}}}` 与独立 SSH 用户名角色；与 Ready `NodeMessage` 隔离，未知字段严格拒绝，状态响应执行整体状态与逐边聚合一致性校验。
- **本机管理协议 1.0**：64 KiB 有界本机管理帧；请求与响应均使用强制显式外信封 `{"envelope":"nexcab.admin.v1","message":{"protocol":{"major":1,"minor":0},"body":{...}}}`；25 个请求操作、18 个成功响应类型、`Error` 错误出口与 27 个错误码全部属于 1.0 全集，无逐请求 minor 门限。
- **协议版本与能力**：节点协议基线 `1.0`，能力 `tcp`、`tcp.complete`、`websocket` 均从版本 1 声明与协商；节点、入网、管理协议版本各自独立，与软件版本解耦。

边界之外：本 crate 只做消息模型、线格式编解码与协议层校验，不实现会话握手流程、连接管理、业务分发、持久化或 CLI 呈现；这些分别由 `nexcab-transport`、`nexcab-daemon`、`nexcab-gateway`、`nexcab-cli` 承担。

## 适用场景与调用方式

- `nexcab-daemon` 使用管理协议服务端分派请求，用节点消息编解码在 SQLite 中持久化目录快照（持久化快照只保存内层 `{type, body}`，不含线上外信封）；
- `nexcab-client` 与 `nexcab-cli` 使用 `admin` 模块编码请求、解码响应并分类错误；
- 协议样本测试加载 `docs/protocols/samples/` 的十六进制完整帧，校验解码、重编码与拒绝路径。

```rust
use nexcab_protocol::framing::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::message::{DirectorySync, NodeMessage, decode_message, encode_message};

// Node frames use a 4-byte big-endian length plus a non-empty MessagePack payload (max 1 MiB).
let payload = encode_message(&NodeMessage::DirectorySync(DirectorySync::default())).expect("encode message");
let frame = encode_frame(&payload).expect("encode node frame");

let mut decoder = NodeFrameDecoder::new();
let frames = decoder.feed(&frame).expect("feed frame");
assert_eq!(frames.len(), 1);
decoder.finish().expect("clean frame boundary");
assert_eq!(decode_message(&frames[0]).expect("decode message"), NodeMessage::DirectorySync(DirectorySync::default()));
```

管理帧（`frame` 模块）用于本机管理协议，负载上限为 64 KiB（`MAX_ADMIN_FRAME_BYTES = 65536`），不是节点帧。

## 主要公开接口

### `frame`（本机管理帧）

| 接口 | 说明 |
|---|---|
| `MAX_ADMIN_FRAME_BYTES` | 65536 字节 |
| `FrameError` | `Io`、`Truncated`、`FrameTooLarge { length }` |
| `write_frame` / `read_frame` | 4 字节大端长度 + 负载；超限在分配负载前拒绝；帧边界干净 EOF 返回 `Ok(None)`；部分帧返回 `Truncated`；重试 `Interrupted` |

### `framing`（节点帧）

| 接口 | 说明 |
|---|---|
| `MAX_NODE_FRAME_BYTES` / `NODE_FRAME_HEADER_BYTES` | 1 MiB 负载上限；4 字节大端长度头 |
| `NodeFrameError` | `Io`、`Truncated`、`FrameTooLarge { length }`、`EmptyPayload` |
| `encode_frame` / `write_frame` / `read_frame` | 有界节点帧编解码；零长度负载拒绝 |
| `NodeFrameDecoder` | `new`、`feed(&mut self, chunk) -> Result<Vec<Vec<u8>>, NodeFrameError>`、`finish()`；容忍任意分片与连续多帧，头部完成即校验长度，出错后毒化，必须关闭流 |

### `message`（节点消息）

| 接口 | 说明 |
|---|---|
| `NODE_ENVELOPE` | 节点消息外信封精确标识 `nexcab.node.v1` |
| `NodeMessage` 枚举 | `Hello`、`DirectorySync`、`DirectoryUpdate`、`ServiceInvoke`、`HealthReport`、`UnlinkNotify`、`SessionReady`、`SessionHeartbeat`、`ServiceAccept`、`ServiceReject`、`RelationRevoke`、`TcpOpen`、`TcpAccept`、`TcpReject`；`kind()` 返回线上类型名，`validate()` 校验消息不变量 |
| 消息结构 | `Hello { node_id, addresses, protocol, capabilities }`、`DirectorySync { grant_id? }`、`DirectoryUpdate { node_id, node_name, version, entries, grant_id? }`、`DirectoryEntry`、`ServiceSummary`、`EndpointType`、`ServiceStatus`、`ServiceInvoke { service_path, grant_id?, upgrade? }`、`ServiceAccept { upgrade? }`、`ServiceReject { code }`、`ServiceRejectCode`（七码 + `not_implemented`）、`HealthReport { node_id, directory_version, services, report_seq?, grant_id? }`、`ServiceHealth`、`UnlinkNotify { node_id }`、`SessionReady { protocol, capabilities }`、`SessionHeartbeat { seq }`、`RelationRevoke { node_id, grants }` |
| `encode_message` / `decode_message` | 编码输出两键外信封；解码先用私有 `raw` 解析原始 MessagePack，校验外层为命名映射、恰好 `envelope`/`message` 两键、无重复键、`envelope` 精确值、`message` 为命名映射，再校验内层 `{type, body}` 形状/重复键/未知类型/字段与尾随字节；外层失败返回 `MessageError::UnsupportedEnvelope` |
| `MessageError` / `ValidationError` | 编解码、外层不支持、形状、重复键、未知类型、尾随字节与字段校验失败；`SessionReady` 接受主版本 1（含 1.0） |
| `NODE_ID_HEX_LEN` | 节点 ID 为 64 位 ASCII 十六进制字符 |

### `enrollment`（入网消息）

| 接口 | 说明 |
|---|---|
| `ENROLLMENT_ENVELOPE` / `ENROLLMENT_PROTOCOL_VERSION` | `nexcab.enroll.v1`；基线 `1.0` |
| `EnrollmentMessage` | `enroll.request`、`enroll.response`、`enroll.confirm`、`enroll.committed`、`enroll.recover`、`enroll.status`、`enroll.error`；`validate()` 校验字段、版本与 grant/状态聚合不变量 |
| `aggregate_enrollment_state` | 公共聚合 helper：任一边 committed → committed；全部 pending → pending；无 committed 且任一边 revoked → revoked；无 committed/revoked 且任一边 expired → expired；全部 superseded → superseded；混合 pending 与终态或无法归类拒绝 |
| `EnrollmentCodecError` | `Decode`、`InvalidShape`、`UnknownMessageType { kind, future_minor }`、`UnknownField { path, key, future_minor }`、`UnsupportedEnvelope`、`UnsupportedVersion`、`Validation`、`TrailingBytes`；外层失败与版本失败可辨识，`future_minor` 区分 1.0/无版本未知类型/字段（按 `invalid_grants`）与未来 minor（`version_unsupported`） |
| `encode_enrollment_message` / `decode_enrollment_message` | 输出/校验强制外信封；入网消息严格拒绝未知字段；同主版本未来 minor 且字段集合完全已知时由 codec 接受并保留版本，服务端按契约钳制到 1.0；客户端仍要求响应协议精确 1.0 |
| 状态规则 | `enroll.status` 空 `grants` 仅允许 `pending`（未准备）或 `expired`；非空列表按 mode 校验 1..=2 条逐边结果且整体 `state` 必须等于逐边聚合；`enroll.committed` 不得 `pending`、不得为空，整体 `state` 必须与逐边聚合一致 |

### `version`（节点协议版本与能力）

| 接口 | 说明 |
|---|---|
| `ProtocolVersion { major, minor }` | `new`、`validate`（拒绝 major 0）、`negotiate(peer)`（major 不同拒绝，同 major 取较小 minor） |
| `PROTOCOL_VERSION` | 节点协议基线 `1.0` |
| `CapabilityMap` / `NegotiatedCapabilities` | 能力名到显式正整数版本列表的映射及协商结果 |
| `validate_capabilities` / `validate_negotiated_capabilities` / `negotiate_capabilities` | 校验名称（≤64 字节小写 ASCII 字母数字及 `.-_`）、版本为正且不重复；逐项选最高共同版本，无共同版本则禁用，能力结果不授予服务权限 |
| `CAPABILITY_TCP` / `TCP_CAPABILITY_VERSION` / `tcp_capability_map` | `tcp` 能力版本 1，本地声明 `tcp:[1]` 与 `tcp.complete:[1]` |
| `CAPABILITY_TCP_COMPLETE` / `TCP_COMPLETE_CAPABILITY_VERSION` / `tcp_completion_enabled` | 同通道 TCP 完成标记能力版本 1 |
| `tcp_channel_enabled` | 要求协议 `major == 1`、协商 `tcp == 1` 且协商 `tcp.complete == 1`；无 minor 条件；其他值或旧 `tcp:3` 均禁用 |
| `CAPABILITY_WEBSOCKET` / `WEBSOCKET_CAPABILITY_VERSION` / `websocket_enabled` / `websocket_capability_map` | `websocket` 能力版本 1，门禁为协议 `major == 1` 且协商结果恰为 1（无 minor 条件）；本地声明 `websocket:[1]` |
| `VersionError` / `CapabilityError` | 版本与能力错误 |

### `admin`（本机管理协议）

| 接口 | 说明 |
|---|---|
| `ADMIN_ENVELOPE` / `ADMIN_PROTOCOL_VERSION` | 外信封 `nexcab.admin.v1`；协议版本 `1.0` |
| `AdminProtocolVersion` | 同 major 协商较小 minor；major 不同或 major 0 拒绝 |
| `AdminRequest` / `AdminRequestBody` | `Ping`、`Status`、`ServiceAdd`、`ServiceUpdate`、`ServiceRemove`、`ServiceEnable`、`ServiceDisable`、`ServiceList`、`ServiceShow`、`Reload`、`Invite`、`Link`、`Unlink`、`NodeList`、`NodeShow`、`NodeAliasShow`、`NodeAliasSet`、`NodeAliasClear`、`NodeAddressList`、`NodeAddressSet`、`NodeAddressClear`、`TcpMappingList`、`TcpMappingShow`、`TcpMappingSetPort`、`TcpMappingSetAuto`；无逐请求 minor 门限 |
| `AdminResponse` / `AdminResponseBody` | `Pong`、`Status`、`ServiceChanged`、`ServiceList`、`ServiceShow`、`Invite`、`Linked`、`Unlinked`、`NodeList`、`NodeShow`、`NodeAlias`、`NodeAddressList`、`NodeAddressSet`、`NodeAddressClear`、`TcpMappingList`、`TcpMappingShow`、`TcpMappingSetPort`、`TcpMappingSetAuto`、`Error`；`AdminResponse::error(...)` 构造错误响应 |
| `AdminErrorCode` | 27 个错误码：`incompatible_version`、`unsupported_request`、`internal`、`invalid_service`、`service_exists`、`service_not_found`、`service_conflict`、`commit_failed`、`reload_required`、`publication_failed`、`response_too_large`、`invalid_node_request`、`node_conflict`、`node_expired`、`node_token_invalid`、`node_identity_mismatch`、`node_not_found`、`node_network`、`ambiguous_node_reference`、`alias_conflict`、`alias_not_found`、`invalid_tcp_request`、`tcp_target_not_found`、`tcp_target_not_tcp_port`、`tcp_port_conflict`、`tcp_port_unavailable`、`tcp_pool_exhausted` |
| 服务/节点/映射视图 | `ServiceGroupView`、`ServiceEntryView`、`ServiceHealthCheck`、`ServiceEndpointType`、`ServiceVisibility`、`NotificationStatus`、`ServiceChange`、`ServiceListResult`、`ServiceShowResult`、`NodeSummaryView`、`NodeDetailView`、`NodeConnectionState`、`NodeOfflineReason`、`NodeAddressView`、`NodeAddressSource`、`NodeInviteResult`、`NodeOperationView`、`NodeRelationView`、`NodeGrantView`、`TcpMappingView`、`MappingMode`、`MappingState` |
| `encode_request` / `decode_request` / `encode_response` / `decode_response` | 命名 MessagePack 映射编解码；请求/响应强制外信封；外层失败返回 `AdminDecodeError::UnsupportedEnvelope`，内层畸形/未知类型/未知错误码返回 `InvalidMessage`；内层已知映射未知可选字段保持忽略 |
| `AdminDecodeError` / `AdminEncodeError` | 解码与编码失败类型 |

管理请求的 `peer` 与 TCP 映射请求的 `source_node_ref` 携带用户引用，解析与授权由守护进程完成。节点概要和详情中的 `name` 为必填显示名，`alias` 为可选本机别名。`NodeAlias` 返回解析后的完整节点 ID 与设置、查得或清除的别名。没有别名的查询响应省略 `alias`。

管理协议的字段级线格式、错误码语义与 64 KiB 响应出口保证见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)；节点协议帧格式与样本见[节点协议帧规范](../../docs/protocols/2026-12-14-NexCab节点协议帧规范.md)和[协议版本兼容表](../../docs/protocols/2026-12-14-协议版本兼容表.md)。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出 |
| [`src/frame.rs`](src/frame.rs) | 本机管理帧有界编解码 |
| [`src/framing.rs`](src/framing.rs) | 节点帧有界编解码与增量 `NodeFrameDecoder` |
| [`src/message.rs`](src/message.rs) | 节点消息结构、外信封与内层命名映射编解码、原始形状校验 |
| [`src/enrollment.rs`](src/enrollment.rs) | 入网控制消息、外信封、严格字段与状态聚合校验 |
| [`src/raw.rs`](src/raw.rs) | 私有原始 MessagePack 解析器，保留 map/array 区别并限制嵌套深度 64 |
| [`src/version.rs`](src/version.rs) | 节点协议版本、能力校验与协商 |
| [`src/admin.rs`](src/admin.rs) | 管理协议版本、外信封、请求/响应/视图/错误码 |
| [`tests/node_protocol.rs`](tests/node_protocol.rs) | 节点消息集成测试：外信封正反例、样本解码/重编码、旧平铺拒绝、分片/帧边界、字段校验、能力矩阵、未知内层字段 |
| [`tests/session_protocol.rs`](tests/session_protocol.rs) | 会话握手/心跳/撤销样本、1.0 ready 与版本拒绝 |
| [`tests/directory_protocol.rs`](tests/directory_protocol.rs) | 目录绑定样本与 grant 校验 |
| [`tests/health_protocol.rs`](tests/health_protocol.rs) | 健康报告样本与序号/授权校验 |
| [`tests/service_protocol.rs`](tests/service_protocol.rs) | 调用/应答/拒绝码样本 |
| [`tests/tcp_protocol.rs`](tests/tcp_protocol.rs) | TCP 转发消息样本与能力门禁（`tcp:1` + `tcp.complete:1`、旧 `tcp:3` 禁用） |
| [`tests/websocket_protocol.rs`](tests/websocket_protocol.rs) | WebSocket 线形式、成对规则与 `websocket` 能力矩阵 |
| [`tests/enrollment_protocol.rs`](tests/enrollment_protocol.rs) | 入网外信封/严格字段/版本/空 grants/聚合一致性样本测试 |
| [`tests/admin_protocol.rs`](tests/admin_protocol.rs) | 管理协议 1.0 全集、外信封拒绝、协商与兼容规则测试 |
| [`tests/raw_allocation.rs`](tests/raw_allocation.rs) | 分配回归测试：声明超限长度时在分配负载前拒绝 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `rmp 0.8`、`rmp-serde 1.3.1`、`serde 1.0`（`derive`） |

关键实现细节：

- 节点消息外信封严格校验先于内层解码：外层必须为命名映射、恰好 `envelope`/`message` 两键、无重复键、`envelope` 精确 `nexcab.node.v1`、`message` 为命名映射；旧平铺帧、缺错外层、外层数组与未知外层字段统一返回 `UnsupportedEnvelope`。
- 内层节点消息保持 `{type, body}` 两键命名映射；嵌套结构要求映射而非位置数组；已知映射中的未知字段被忽略以保持同大版本兼容，已知结构重复键以 `DuplicateKey` 拒绝。
- `endpoint` 缺键与显式 `nil` 被区分：`tcp_port` 服务出现该键即拒绝，`http_path` 服务必须有有效路径；目录消息不携带 `upstream`。
- `hello` 地址要求可达 IPv4 或带方括号 IPv6 的 `IP:port`，拒绝未指定地址与零端口。
- 入网消息外信封严格校验后，内层仅接受 7 类白名单类型与完整已知字段集合；未知字段返回 `UnknownField`；协议主版本不为 1 返回 `UnsupportedVersion`；同主版本未来 minor 保留在解码结果中供服务端钳制，客户端需独立要求响应精确 1.0。
- `enroll.status` 与 `enroll.committed` 整体状态必须与逐边聚合结果一致；空状态列表仅 `pending`/`expired` 状态响应合法；`enroll.committed` 不得 `pending` 或为空。
- 管理协议请求与响应均带显式外信封与内层 `protocol` 字段；外层失败返回 `UnsupportedEnvelope`；内层已知映射未知可选字段按既有规则忽略；无逐请求 minor 门限。
- 管理协议与节点协议的帧上限不同：管理帧 64 KiB，节点帧 1 MiB 且禁止空负载。

## 上下游依赖关系

- **依赖**：`rmp 0.8`、`rmp-serde 1.3.1`、`serde 1.0`（derive）。不依赖任何工作区 crate。
- **上游调用方**：`nexcab-client`（管理协议编解码）、`nexcab-daemon`（管理协议服务端、节点目录快照持久化与入网分派）、`nexcab-transport`（入网帧编解码与错误分类）、`nexcab-cli`（状态/服务视图类型与协议常量）、`nexcab-platform` 不依赖本 crate。
- **设计关系**：`nexcab-core` 与服务路由快照不依赖本 crate；协议层对服务字段有独立的线格式校验规则，避免把本机内部模型直接暴露到节点协议。

## 已实现功能

- 节点协议 1.0 的有界帧编解码（阻塞 `read_frame`/`write_frame` 与增量 `NodeFrameDecoder`），含分片、连续帧、超限前置拒绝、空负载拒绝与错误后毒化。
- 14 类节点消息的结构、强制外信封、内层命名映射编解码、原始形状校验、重复键拒绝、未知内层可选字段兼容、地址与字段校验。
- 节点协议版本与能力协商规则（major 兼容、取较小 minor、最高共同能力版本）；`tcp:1`/`tcp.complete:1`/`websocket:1` 精确门限且无 minor 前提；无交集或旧 `tcp:3` 停用。
- 入网协议 1.0 的 7 类控制消息外信封编解码、严格已知字段校验、版本错误分类、`pending`/`expired` 空状态与逐边聚合一致性校验。
- 管理协议 1.0 的全部 25 个请求、18 个成功响应类型、错误出口与 27 个错误码；请求与响应强制外信封；协商同 major 取小、major 不同/0 拒绝。
- 协议样本的完整帧十六进制 fixture 读取与往返/拒绝验证；旧平铺样本作为 `legacy_*` 固定外层拒绝输入保留。

## 部分实现 / 原型 / 未实现项

- 本 crate 不包含会话握手流程、连接建立后的分发与关闭动作、身份/授权/资源门限与状态机执行；这些在 `nexcab-transport`、`nexcab-daemon` 等调用方实现。入网同主版本未来 minor 的钳制方向、响应精确 1.0 客户端判定、`EnrollmentCodecError` 到 `version_unsupported`/直接关闭的映射由 transport/daemon/client 接线完成。
- 管理服务分派、单连接多请求循环与 64 KiB 响应出口回退策略由 `nexcab-daemon::admin` 实现，本 crate 只提供消息模型、外信封编解码和错误码。
- `service.invoke`/`tcp.open` 的准入、授权复核、转发语义与资源预算在 `nexcab-daemon`；`directory.update` 的持久化由 `nexcab-daemon` 使用本 crate 的内层编解码实现。

## 测试

`cargo test --locked -p nexcab-protocol`

## 已知限制

- 节点消息解码要求原始 MessagePack 为单一值且无尾随字节；外层严格、内层未知可选字段仅在已知映射内被忽略；旧平铺帧不兼容且不提供回退。
- 管理协议负载上限 64 KiB；响应大小预测量与业务拒绝由服务端在提交前/编码出口完成，本 crate 不做业务大小拒绝。
- 管理协议不提供认证令牌；管理面安全依赖本机 IPC 端点权限（见 `nexcab-platform`）。
- 序列化按命名映射确定性输出；持久化目录快照使用内层 `{type, body}` 编码，不包含线上外信封。

## 相关文档

- [快速开始](../../README.md)
- [节点协议帧规范](../../docs/protocols/2026-12-14-NexCab节点协议帧规范.md)
- [协议版本兼容表](../../docs/protocols/2026-12-14-协议版本兼容表.md)
- [协议消息样本](../../docs/protocols/samples/README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
