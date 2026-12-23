# nexcab-protocol

阶段编号来自[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。

## 职责与边界

`nexcab-protocol` 定义 NexCab 的两套消息协议及其编码、版本与错误类型：

- **节点协议基线（CAB-004，协议版本 1.0）**：4 字节大端长度前缀 + MessagePack 负载的有界节点帧、六类节点消息（`hello`、`directory.sync`、`directory.update`、`service.invoke`、`health.report`、`unlink.notify`）、协议版本协商与能力协商；CAB-015 起含 1.1 `relation.revoke` 编解码与校验。
- **协议 1.1 握手与心跳消息（CAB-010）**：`session.ready`（协商协议 ≥1.1 + 单版本能力映射）与 `session.heartbeat { seq }`（正整数递增序号）编解码、映射形状校验与正反例样本测试（`tests/session_protocol.rs`）；1.1 目录、健康、调用应答与撤销 codec 已由 CAB-012～015 实现。
- **协议 1.2 TCP 转发消息（P4）**：`tcp.open { entry_id, grant_id }`、`tcp.accept {}`、`tcp.reject { code }` 编解码、字段/形状/重复键/未知拒绝码校验（`tests/tcp_protocol.rs`），以及 `tcp_channel_enabled` 三门禁（协商 Minor ≥1.2、`tcp` 能力结果恰为 3 且 `tcp.complete` 能力结果恰为 1；`tcp:2`/`tcp:4`/选中 4 或缺 `tcp.complete:1` 一律停用，缺完成能力时开通道前禁用 TCP）与 `tcp_capability_map()` 本地能力声明（声明 `tcp:[3]` 与 `tcp.complete:[1]`）；R7 相关样本已逐帧核对（含 `hello_v1_2_tcp4`、`reject_tcp_endpoint_nil`、`reject_tcp_open_long_entry_id`，并新增仓库样本 `hello_v1_2_tcp_complete.frame.hex`）。
- **WebSocket 升级意图线形式（P5，CAB-008/014）**：`websocket` 能力（版本 1）与 `websocket_enabled` 门禁（协议 1.x 且 minor ≥1 且协商结果恰为 1，更高版本不推断支持 1）及 `websocket_capability_map()` 声明（`websocket:[1]`，支持 WS 的新版节点无条件声明）；`service.invoke` 新增可选 `upgrade` 字段与 `ws:` 路径前缀形式（`ws:` 前缀与 `upgrade:"websocket"` 必须成对，总长 ≤4096；旧端经既有「路径须以 `/` 开头」规则 fail-closed，不会被误读为普通调用），`service.accept` 新增可选 `upgrade` 升级确认，`service.reject` 新增 `not_implemented` 码（映射 HTTP 501，仅在 WS 线形式且协商保护的新-新会话上由 owner 发送）；普通调用/普通准入的编码字节逐字节不变（既有样本回归）。测试：`tests/websocket_protocol.rs`。
- **入网控制消息（CAB-009，协议 1.1 入网专用）**：独立 `enrollment` 模块的 `enroll.request/response/confirm/committed/recover/status/error` 命名映射编解码、字段/版本/grant 形状校验与正反例样本测试，与 Ready `NodeMessage` 隔离。
- **本机管理协议（1.0 / 1.1 / 1.2 / 1.3 / 1.4 / 1.5）**：本机管理流的 64 KiB 有界帧、请求/响应信封、`ping`/`status`、`service_*`/`reload`、CAB-009 `invite`/`link`/`unlink`、只读节点诊断 `node_list`/`node_show`、对端拨号地址维护 `node_address_list`/`node_address_set`/`node_address_clear` 与 TCP 映射管理 `tcp_mapping_list`/`tcp_mapping_show`/`tcp_mapping_set_port`/`tcp_mapping_set_auto` 请求（1.5）、服务/节点/地址/映射视图、错误码和版本协商。

边界之外：本 crate 只做消息模型与编解码，不实现会话握手流程、连接管理、服务注册表、网关转发或 CLI 呈现；这些分别由 `nexcab-transport`、`nexcab-daemon`、`nexcab-gateway`、`nexcab-cli` 承担。通用 `HandshakeConfig::new` 默认声明 1.1 且能力为空；生产 daemon 已装配 TCP 后端，显式声明 1.2 与 `tcp:[3]`、`tcp.complete:[1]`。节点协议消息样本与规范位于 `docs/protocols/`；节点协议版本（1.0 基线、1.1 会话与调用、1.2 TCP 转发消息；入网消息要求 1.1）与管理协议版本（1.5）独立于软件版本 0.1.0。

## 适用场景与调用方式

- `nexcab-daemon` 用本 crate 的管理协议服务端分派请求、用节点消息在 SQLite 中持久化目录快照；
- `nexcab-client` 和 `nexcab-cli` 使用 `admin` 模块编码请求、解码响应并分类错误；
- 协议样本测试（`tests/node_protocol.rs`）直接加载 `docs/protocols/samples/` 下的十六进制完整帧，校验解码、重编码与拒绝路径。

```rust
use nexcab_protocol::node_frame::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::node_message::{DirectorySync, NodeMessage, decode_message, encode_message};

// Node frames use a 4-byte big-endian length plus a non-empty MessagePack payload (max 1 MiB).
let payload = encode_message(&NodeMessage::DirectorySync(DirectorySync::default())).expect("encode message");
let frame = encode_frame(&payload).expect("encode node frame");

// The incremental decoder accepts arbitrary chunk boundaries.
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

### `node_frame`（节点帧）

| 接口 | 说明 |
|---|---|
| `MAX_NODE_FRAME_BYTES` / `NODE_FRAME_HEADER_BYTES` | 1 MiB 负载上限；4 字节大端长度头 |
| `NodeFrameError` | `Io`、`Truncated`、`FrameTooLarge { length }`、`EmptyPayload` |
| `encode_frame` / `write_frame` / `read_frame` | 有界节点帧编解码；零长度负载拒绝 |
| `NodeFrameDecoder` | `new`、`feed(&mut self, chunk) -> Result<Vec<Vec<u8>>, NodeFrameError>`、`finish()`；容忍任意分片与连续多帧，头部完成即校验长度，出错后毒化，必须关闭流 |

### `node_message`（节点消息）

| 接口 | 说明 |
|---|---|
| `NodeMessage` 枚举 | `Hello`、`DirectorySync`、`DirectoryUpdate`、`ServiceInvoke`、`HealthReport`、`UnlinkNotify`、`SessionReady`、`SessionHeartbeat`、`ServiceAccept`、`ServiceReject`、`RelationRevoke`、`TcpOpen`、`TcpAccept`、`TcpReject`；`kind()` 返回线上类型名，`validate()` 校验消息不变量 |
| 消息结构 | `Hello { node_id, addresses, protocol, capabilities }`、`DirectorySync::default()`、`DirectoryUpdate { node_id, node_name, version, entries, grant_id }`、`DirectoryEntry { service, status, last_updated }`、`ServiceSummary`、`EndpointType`、`ServiceStatus`、`ServiceInvoke { service_path, grant_id, upgrade? }`（`upgrade` 为 P5 可选升级意图，缺失即普通调用）、`ServiceAccept { upgrade? }`（P5 可选升级确认，缺失即普通准入）、`ServiceReject { code }`、`ServiceRejectCode`（既有七码 + P5 `not_implemented`）、`HealthReport { node_id, directory_version, services, report_seq, grant_id }`、`ServiceHealth`、`UnlinkNotify { node_id }`、`SessionReady { protocol, capabilities }`、`SessionHeartbeat { seq }` |
| `encode_message` / `decode_message` | 命名映射（`rmp_serde::to_vec_named`）编码；解码前先用私有 `raw_value` 解析原始 MessagePack，验证信封与各层结构均为映射、拒绝已知结构重复键、拒绝未知类型/缺失字段/尾随字节，再经 serde 解码并校验 |
| `MessageError` / `ValidationError` | 编解码、形状、重复键、未知类型、尾随字节与字段校验失败 |
| `NODE_ID_HEX_LEN` | 节点 ID 为 64 位 ASCII 十六进制字符 |

### `version`（节点协议版本与能力）

| 接口 | 说明 |
|---|---|
| `ProtocolVersion { major, minor }` | `new`、`validate`（拒绝 major 0）、`negotiate(peer)`（major 不同拒绝，同 major 取较小 minor） |
| `PROTOCOL_VERSION` | 节点协议基线 `1.0` |
| `CapabilityMap` / `NegotiatedCapabilities` | 能力名到显式正整数版本列表的映射及协商结果 |
| `validate_capabilities` / `validate_negotiated_capabilities` / `negotiate_capabilities` | 校验名称（≤64 字节小写 ASCII 字母数字及 `.-_`）、版本为正且不重复（协商结果要求单版本为正）；逐项选最高共同版本，无共同版本则禁用，能力结果不授予服务权限 |
| `CAPABILITY_WEBSOCKET` / `WEBSOCKET_CAPABILITY_VERSION` / `websocket_enabled` / `websocket_capability_map` | P5 WebSocket 能力名与版本 1；门禁为协议 1.x 且 minor ≥1 且协商结果恰为 1（选中其他版本一律不启用）；本地声明 `websocket:[1]` |
| `VersionError` / `CapabilityError` | 版本与能力错误 |

### `admin`（本机管理协议）

| 接口 | 说明 |
|---|---|
| `ADMIN_PROTOCOL_VERSION` | `1.5`（1.0 基线仅 `ping`/`status`；1.1 服务注册；1.2 节点入网/撤销；1.3 只读节点诊断；1.4 对端拨号地址维护；1.5 TCP 映射管理） |
| `AdminProtocolVersion` | 同 major 协商较小 minor；major 不同或 major 0 拒绝 |
| `AdminRequest` / `AdminRequestBody` | `Ping`、`Status`、`ServiceAdd`、`ServiceUpdate`、`ServiceRemove`、`ServiceEnable`、`ServiceDisable`、`ServiceList`、`ServiceShow`、`Reload`、`Invite`、`Link`、`Unlink`、`NodeList`、`NodeShow`、`NodeAddressList`、`NodeAddressSet`、`NodeAddressClear`、`TcpMappingList`、`TcpMappingShow`、`TcpMappingSetPort`、`TcpMappingSetAuto`；`min_minor()` 标明请求所需 minor（节点诊断要求 minor >= 3，拨号地址维护要求 minor >= 4，TCP 映射管理要求 minor >= 5） |
| `AdminResponse` / `AdminResponseBody` | `Pong`、`Status`、`ServiceChanged`、`ServiceList`、`ServiceShow`、`Invite`、`Linked`、`Unlinked`、`NodeList`、`NodeShow`、`NodeAddressList`、`NodeAddressSet`、`NodeAddressClear`、`TcpMappingList`、`TcpMappingShow`、`TcpMappingSetPort`、`TcpMappingSetAuto`、`Error`；`AdminResponse::error(...)` 构造错误响应 |
| `AdminErrorCode` | `incompatible_version`、`unsupported_request`、`internal`、`invalid_service`、`service_exists`、`service_not_found`、`service_conflict`、`commit_failed`、`reload_required`、`publication_failed`、`response_too_large`、节点相关 `invalid_node_request`/`node_conflict`/`node_expired`/`node_token_invalid`/`node_identity_mismatch`/`node_not_found`/`node_network`、TCP 映射相关 `invalid_tcp_request`/`tcp_target_not_found`/`tcp_target_not_tcp_port`/`tcp_port_conflict`/`tcp_port_unavailable`/`tcp_pool_exhausted` |
| 服务视图 | `ServiceGroupView`、`ServiceEntryView`、`ServiceHealthCheck`、`ServiceEndpointType`、`ServiceVisibility`、`NotificationStatus`、`ServiceChange`、`ServiceListResult`、`ServiceShowResult` |
| 节点视图 | `NodeSummaryView`、`NodeDetailView`（字段白名单一致：`node_id`/可选 `name`/`state`/可选 `offline_reason`，不含关系方向）、`NodeConnectionState`（`online`/`connecting`/`offline`/`unavailable`）、`NodeOfflineReason`（封闭归类原因，不含地址/pin/密钥/令牌/原始错误）、`NodeAddressView`（`node_id`/`source`/`addresses`）、`NodeAddressSource`（`override`/`default`）、`NodeInviteResult`、`NodeOperationView`、`NodeRelationView`、`NodeGrantView` |
| 映射视图 | `TcpMappingView`（`source_node_id`/`entry_id`/可选 `assigned_port`/`mode`/`state`/可选 `last_error`；`assigned_port` 与 `last_error` 缺省时省略字段而非 `null`，不含 upstream/显示名/组/健康）、`MappingMode`（`auto`/`manual`）、`MappingState`（`active`/`unallocated`/`conflict`） |
| `encode_request` / `decode_request` / `encode_response` / `decode_response` | 命名 MessagePack 映射编解码；`AdminDecodeError`、`AdminEncodeError` 报告失败 |

管理协议的字段级线格式、错误码语义与 64 KiB 响应出口保证见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)；节点协议帧格式与样本见[节点协议帧规范](../../docs/protocols/2026-12-14-NexCab节点协议帧规范.md)和[协议版本兼容表](../../docs/protocols/2026-12-14-协议版本兼容表.md)。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出 |
| [`src/frame.rs`](src/frame.rs) | 本机管理帧有界编解码 |
| [`src/node_frame.rs`](src/node_frame.rs) | 节点帧有界编解码与增量 `NodeFrameDecoder` |
| [`src/node_message.rs`](src/node_message.rs) | 节点消息结构、命名映射编码/解码、原始形状校验入口 |
| [`src/raw_value.rs`](src/raw_value.rs) | 私有原始 MessagePack 解析器，保留 map/array 区别并限制嵌套深度 64 |
| [`src/version.rs`](src/version.rs) | 节点协议版本、能力校验与协商 |
| [`src/admin.rs`](src/admin.rs) | 管理协议版本、请求/响应/视图/错误码 |
| [`tests/node_protocol.rs`](tests/node_protocol.rs) | 协议集成测试：样本解码/重编码、分片与连续帧、超限/空帧/截断、畸形消息、版本表、能力矩阵、字段校验、`upstream` 不发布、未知可选字段、位置数组拒绝、显式 `nil` 拒绝、地址边界、重复键拒绝 |
| [`tests/admin_protocol_v1_5.rs`](tests/admin_protocol_v1_5.rs) | 管理协议 1.5 集成测试：新请求/响应 MessagePack 往返、`TcpMappingView` 字段集与省略规则、1.4 协议信封与新请求体可编码、1.4 响应解码不受影响、minor 门禁与非法枚举/未知错误码拒绝 |
| [`tests/raw_allocation.rs`](tests/raw_allocation.rs) | 分配回归测试：声明超限长度时在分配负载前拒绝 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `rmp 0.8`、`rmp-serde 1.3.1`、`serde 1.0`（`derive`） |

关键实现细节：

- 节点消息编码为 `{"type": ..., "body": {...}}` 两键命名映射；嵌套结构同样要求映射而非位置数组。已知映射中的未知字段被忽略以保持同 major 兼容，但已知结构重复键在 serde 转换前以 `DuplicateKey` 拒绝。
- `endpoint` 缺键与显式 `nil` 被区分：`tcp_port` 服务出现该键即拒绝，`http_path` 服务必须有有效路径；目录消息不携带 `upstream`。
- `hello` 地址要求可达 IPv4 或带方括号 IPv6 的 `IP:port`，拒绝未指定地址与零端口。
- 管理协议请求与响应均带 `protocol` 字段；1.0 客户端可继续 `ping`/`status`，发送 minor ≥1 的请求在协商 minor 不足时得到 `unsupported_request`。
- 管理协议和节点协议的帧上限不同：管理帧 64 KiB，节点帧 1 MiB 且禁止空负载。

## 上下游依赖关系

- **依赖**：`rmp 0.8`、`rmp-serde 1.3.1`、`serde 1.0`（derive）。不依赖任何工作区 crate。
- **上游调用方**：`nexcab-client`（管理协议编解码）、`nexcab-daemon`（管理协议服务端、节点目录快照持久化）、`nexcab-cli`（状态/服务视图类型与协议常量）、`nexcab-platform` 不依赖本 crate。
- **设计关系**：`nexcab-core` 与服务路由快照不依赖本 crate；协议层对服务字段有独立的线格式校验规则，避免把本机内部模型直接暴露到节点协议。

## 已实现功能

- 节点协议 1.0 的两类帧编解码（阻塞 `read_frame`/`write_frame` 与增量 `NodeFrameDecoder`），含分片、连续帧、超限前置拒绝、空负载拒绝与错误后毒化。
- 六类节点消息的结构、命名映射编解码、原始形状校验、重复键拒绝、未知可选字段兼容、地址与字段校验。
- 节点协议版本与能力协商规则（major 兼容、取较小 minor、最高共同能力版本）。
- P5 WebSocket 升级意图线形式：`websocket:[1]` 能力声明与 `websocket_enabled` 门禁、`service.invoke` 的 `ws:` 路径前缀 + `upgrade` 成对形式（含 4096 总长上限与配对拒绝）、`service.accept` 的 `upgrade` 确认、`service.reject` 的 `not_implemented`（501）码；普通调用/准入编码字节不变（`tests/websocket_protocol.rs` 与既有样本回归）。
- 管理协议 1.1 的请求/响应信封、全部请求类型、服务视图、错误码及真实编码测量所需的编解码接口。
- 管理协议 1.5 的 TCP 映射管理请求/响应、`TcpMappingView`/`MappingMode`/`MappingState` 与六个专属错误码；1.4 协议信封兼容（既有 1.0～1.4 编码不变、未知字段忽略规则不变）。
- 协议样本的完整帧十六进制 fixture 读取与往返验证（测试加载 `docs/protocols/samples/*.hex`）。

## 部分实现 / 原型 / 未实现项

- 节点协议包含 1.0 基线、CAB-009 入网控制消息与 CAB-010 的 `session.ready`/`session.heartbeat` 消息；不包含 `hello` 会话流程、连接建立后的消息分发与不兼容关闭动作（在 daemon `session` 模块），已包含 1.1 目录/健康/调用应答/撤销消息（CAB-012～015）的编解码；关系持久化在 daemon `enrollment` 模块。
- `service.invoke` 的 1.1 `grant_id` 校验与 `service.accept`/`service.reject` 编解码已实现；转发语义与准入在 `nexcab-daemon::invoke`（CAB-014）；协议 1.2 `tcp.open`/`tcp.accept`/`tcp.reject` 编解码与 `tcp` 能力门禁已实现，准入、有界复制与许可释放见 `nexcab-daemon::tcp::forward`（已接入回环 TCP 监听器；`/tcp/` 跳转入口由 `nexcab-gateway` 保留路径族与 daemon 注入解析器实现）；`health.report` 的 1.1 `report_seq`/`grant_id` 编解码校验已在 CAB-013 实现，探测与仅展示视图在 `nexcab-daemon::health`；`unlink.notify` 仍为 1.0 尽力通知且 P2 不用于撤销；CAB-015 已实现 1.1 `relation.revoke`（非空 `grants`、逐边 `(caller,owner,grant_id)`、缺/空拒绝），其控制流分发与撤销/宽限期执行见 `nexcab-daemon` 的 `session`/`peer`/`node`/`enrollment`/`invoke`；`directory.sync` 的远程目录同步实现见 CAB-012 `nexcab-daemon::directory_sync`。
- `DirectoryUpdate` 的 SQLite 持久化由 `nexcab-daemon::directory_store` 使用本 crate 的编解码实现；版本化迁移与关闭流程属于 CAB-005/`nexcab-daemon::storage`，不在本 crate。
- 管理服务分派、单连接多请求循环与 64 KiB 响应出口回退策略由 `nexcab-daemon::admin` 实现，本 crate 只提供消息类型和错误码。

## 测试

`cargo test --locked -p nexcab-protocol`

## 已知限制

- 节点协议仅支持 `http://` 上游语义之外的既有帧/消息约束；协议定义 WebSocket 升级意图线形式（`websocket` 能力、`ws:` 形式与 `upgrade` 字段），但不定义 WebSocket 帧协议、TLS 或 HTTP2；帧协议与数据面（握手校验、有界透明字节转发）在 `nexcab-gateway`，跨节点传输能力属于 `nexcab-transport`。
- 节点帧解码器出错后不可复用，调用方必须关闭流；同一分片若先完成合法帧后遇到后续错误，该分片的帧会被丢弃并返回错误（流必须关闭）。
- 节点消息解码要求原始 MessagePack 为单一值且无尾随字节；未知消息类型直接拒绝，未知可选字段仅在已知映射内被忽略。
- 管理协议负载上限 64 KiB；服务配置 TOML 与查询响应大小约束由服务端在提交前预校验，本 crate 不做业务大小拒绝。
- 管理协议不提供认证令牌；管理面安全依赖本机 IPC 端点权限（见 `nexcab-platform`）。
- 节点消息 codec 为统一 1.0～1.2 解码器（不按会话版本裁剪可解码类型）；`tcp.*` 消息是否允许由调用方用 `tcp_channel_enabled` 门禁判定，1.1 会话收到 `tcp.open` 由 daemon 关闭通道且不写应答帧。样本/协议版本表覆盖 1.0/1.1 与新增的 1.2 `hello_v1_2_tcp_complete.frame.hex`（其余 R7 1.2 样本文件随设计文件集合并入），`tests/tcp_protocol.rs` 以内嵌十六进制常量逐帧核对相关样本（`reject_tcp_endpoint_nil` 直接引用基线样本文件）。

## 相关文档

- [快速开始](../../README.md)
- [节点协议帧规范](../../docs/protocols/2026-12-14-NexCab节点协议帧规范.md)
- [协议版本兼容表](../../docs/protocols/2026-12-14-协议版本兼容表.md)
- [协议消息样本](../../docs/protocols/samples/README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
