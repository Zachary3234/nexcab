# 节点协议消息样本

本目录保存节点、入网控制消息与拒绝样本的完整帧（4 字节大端长度 + MessagePack 负载）十六进制文本，允许空白换行。当前基线为节点协议 1.0、入网协议 1.0；所有在线帧负载使用强制显式外信封：

- 节点消息：`{"envelope": "nexcab.node.v1", "message": {"type": "<类型>", "body": {...}}}`；
- 入网消息：`{"envelope": "nexcab.enroll.v1", "message": {"type": "enroll.*", "body": {...}}}`；
- 本机管理请求与响应：`{"envelope": "nexcab.admin.v1", "message": {"protocol": {"major": 1, "minor": 0}, "body": {...}}}`。

外信封必须为命名映射且恰好包含 `envelope` 与 `message` 两键，无重复键或未知外层字段，`envelope` 为精确字符串，`message` 为命名映射；外层失败在进入内层解析前拒绝。正向样本按确定性 MessagePack 编码独立生成，要求解码后重编码字节完全一致；拒绝样本用于锁定外层拒绝、形状、重复键、未知字段、版本、能力与状态聚合拒绝行为。

规范与字段定义见[节点协议帧规范](../2026-12-14-NexCab节点协议帧规范.md)，版本与能力协商见[协议版本兼容表](../2026-12-14-协议版本兼容表.md)，自动化测试位于 `crates/protocol/tests/`（节点、会话、目录、健康、调用、TCP、WebSocket、入网与管理）。

## 验证边界

- **节点消息样本**由 `crates/protocol/tests/node_protocol.rs`、`session_protocol.rs`、`directory_protocol.rs`、`health_protocol.rs`、`service_protocol.rs`、`tcp_protocol.rs` 与 `websocket_protocol.rs` 加载或引用，校验解码、重编码与错误类别。
- **入网消息样本**由 `crates/protocol/tests/enrollment_protocol.rs` 校验；入网 codec 拒绝未知字段（不忽略），同主版本未来次版本在字段集合完全已知时由 codec 接受并保留版本值，供服务端钳制到 1.0；主版本不同或主版本 0 返回可辨识的版本不支持错误。
- **管理协议**在本目录没有十六进制样本。`crates/protocol/src/admin.rs` 的内嵌测试和 `crates/protocol/tests/admin_protocol.rs` 的集成测试覆盖 25 个请求、18 个成功响应类型、错误响应及 27 个错误码，校验实际消息字段、外信封和拒绝输入。
- **旧平铺样本**统一以 `legacy_` 前缀保留，只用于验证外层拒绝（节点与外层形状错误为 `UnsupportedEnvelope`；入网为 `UnsupportedEnvelope`），不进入内层版本、能力或业务分支；旧样本不能作为兼容实现证据。`reject_empty_frame`、`reject_oversized_frame`、`reject_truncated_frame` 与 `reject_malformed_msgpack` 仍为帧层/畸形负载夹具。

## 节点正向样本

| 文件 | 说明 | 预期 |
|---|---|---|
| `hello_v1_0.frame.hex` | `hello`，协议 1.0，能力 `tcp:[1]`、`tcp.complete:[1]`、`websocket:[1]` | 外信封解码/重编码一致；协商 1.0 与三项能力 |
| `hello_v2_0.frame.hex` | `hello`，协议 2.0，新外信封 | 消息可解码；协议协商 `IncompatibleMajor` |
| `hello_ipv6.frame.hex` | `hello`，协议 1.0，IPv4/IPv6 地址，目标三项能力 | 外信封解码/重编码一致 |
| `hello_unknown_fields.frame.hex` | 内层消息体、`protocol` 与内层信封携带未知字段（外层严格） | 忽略未知内层字段；已知字段等于 `hello_v1_0`，重编码回到规范字节 |
| `session_ready.frame.hex` | `session.ready`，选定协议 1.0，能力 `tcp:1`、`tcp.complete:1`、`websocket:1` | 外信封解码/重编码一致；与协商结果一致后进入 Ready |
| `session_heartbeat.frame.hex` | `session.heartbeat`，`seq=1` | 外信封解码/重编码一致 |
| `directory_sync.frame.hex` | 目录完整快照请求（空映射） | 外信封解码/重编码一致 |
| `directory_sync_v1_1.frame.hex` | 带 `grant_id` 的目录完整快照请求（文件名为沿用的绑定样本名，内容为 1.0 外信封） | 外信封解码/重编码一致 |
| `directory_update.frame.hex` | 来源 `gpu-01` 版本 7，两个服务（`ollama-http` HTTP 与 `webui-tcp` TCP） | 外信封解码/重编码一致；不含 `upstream` |
| `directory_update_v1_1.frame.hex` | 同上快照带 `grant_id` | 外信封解码/重编码一致 |
| `directory_update_unknown_fields.frame.hex` | 条目、`service` 与消息体含未知字段（含 `upstream`） | 忽略未知字段，重编码不含 `upstream` |
| `service_invoke.frame.hex` | `service_path: /v1/chat/completions`（无 `grant_id`） | 外信封解码/重编码一致 |
| `service_invoke_v1_1.frame.hex` | `service.invoke` 带 `grant_id` | 外信封解码/重编码一致 |
| `service_accept.frame.hex` | `service.accept` 空映射 | 外信封解码/重编码一致 |
| `service_reject.frame.hex` | `service.reject`，`code=unauthorized` | 外信封解码/重编码一致 |
| `health_report.frame.hex` | 目录版本 7 下 `ollama-http=healthy`、`webui-tcp=unhealthy`（无新增字段） | 外信封解码/重编码一致 |
| `health_report_v1_1.frame.hex` | 目录版本 7、`report_seq=3`、`grant_id` | 外信封解码/重编码一致 |
| `relation_revoke.frame.hex` | 单向 `relation.revoke`，发送者 B 撤销 B→A 的 `grant_id` | 外信封解码/重编码一致 |
| `relation_revoke_dual.frame.hex` | 双向 `relation.revoke`，两条边各自 `grant_id` | 外信封解码/重编码一致 |
| `unlink_notify.frame.hex` | 通知节点移除关系 | 外信封解码/重编码一致 |
| `tcp_open.frame.hex` | `tcp.open`，`entry_id=webui-tcp`，合法 `grant_id` | 外信封解码/重编码一致 |
| `tcp_accept.frame.hex` | `tcp.accept` 空映射 | 外信封解码/重编码一致 |
| `tcp_reject.frame.hex` | `tcp.reject`，`code=unauthorized` | 外信封解码/重编码一致 |
| `tcp_reject_overloaded.frame.hex` | `tcp.reject`，`code=overloaded` | 外信封解码/重编码一致 |

## 节点拒绝样本

| 文件 | 说明 | 预期 |
|---|---|---|
| `reject_outer_missing_envelope.frame.hex` | 外层缺少 `envelope` 键 | `UnsupportedEnvelope` |
| `reject_outer_wrong_envelope.frame.hex` | 外层 `envelope=nexcab.node.v2` | `UnsupportedEnvelope` |
| `reject_outer_extra_key.frame.hex` | 外层多出未知键 | `UnsupportedEnvelope` |
| `reject_outer_duplicate_key.frame.hex` | 外层重复键 | `UnsupportedEnvelope` |
| `reject_outer_array.frame.hex` | 外层编码为数组 | `UnsupportedEnvelope` |
| `reject_envelope_array.frame.hex` | 外层合法但 `message` 编码为数组 | `UnsupportedEnvelope` |
| `reject_oversized_frame.hex` | 仅 4 字节头部，声明 `MAX_NODE_FRAME_BYTES + 1` | `FrameTooLarge`，不分配负载 |
| `reject_empty_frame.hex` | 声明长度 0 | `EmptyPayload` |
| `reject_truncated_frame.hex` | 完整帧缺末尾字节 | `Truncated` |
| `reject_malformed_msgpack.frame.hex` | 负载为保留标记 `0xc1` | `Malformed` / 解码失败 |
| `reject_unknown_type.frame.hex` | 内层 `type: future.message` | `UnknownMessageType` |
| `reject_missing_field.frame.hex` | `hello` 缺少必需字段 | `Decode` |
| `reject_trailing_bytes.frame.hex` | 合法新外信封 `hello` 后追加 `0x00` | `TrailingBytes { remaining: 1 }` |
| `reject_zero_capability_version.frame.hex` | 能力 `tcp:[0]` | `Capability(NonPositiveVersion)` |
| `reject_invalid_endpoint.frame.hex` | `tcp_port` 服务携带 `endpoint` 字符串 | `UnexpectedTcpEndpoint` |
| `reject_array_body.frame.hex` | `directory.sync` 消息体为空数组 `[]` | `InvalidShape { path: "directory.sync.body", expected: "map" }` |
| `reject_positional_protocol.frame.hex` | `hello.protocol` 编码为位置数组 | `InvalidShape { path: "hello.protocol", expected: "map" }` |
| `reject_positional_service.frame.hex` | `directory.update` 的 `service` 编码为位置数组 | `InvalidShape` |
| `reject_positional_entry.frame.hex` | `entries` 元素编码为位置数组 | `InvalidShape` |
| `reject_tcp_endpoint_nil.frame.hex` | `tcp_port` 服务带 `endpoint: nil` 键 | `UnexpectedTcpEndpoint` |
| `reject_http_endpoint_nil.frame.hex` | `http_path` 服务带 `endpoint: nil` 键 | `MissingHttpEndpoint` |
| `reject_invalid_address_hostname.frame.hex` | 地址 `example.com:7040` | `InvalidAddress { index: 0 }` |
| `reject_invalid_address_unbracketed_ipv6.frame.hex` | 未加方括号 IPv6 地址 | `InvalidAddress { index: 0 }` |
| `reject_invalid_address_zero_port.frame.hex` | 地址端口 0 | `InvalidAddress { index: 0 }` |
| `reject_invalid_address_unspecified.frame.hex` | 通配地址 `0.0.0.0:7040` | `InvalidAddress { index: 0 }` |
| `reject_duplicate_capability_zero_first.frame.hex` | 能力重复键（先 `tcp:[0]`） | `DuplicateKey { path: "hello.capabilities", key: "tcp" }` |
| `reject_duplicate_capability_zero_last.frame.hex` | 能力重复键（后 `tcp:[0]`） | `DuplicateKey { path: "hello.capabilities", key: "tcp" }` |
| `reject_duplicate_capability_conflict_1_first.frame.hex` | 能力冲突重复键 | `DuplicateKey` |
| `reject_duplicate_capability_conflict_2_first.frame.hex` | 能力冲突重复键 | `DuplicateKey` |
| `reject_duplicate_protocol_key.frame.hex` | `protocol` 重复 `major` | `DuplicateKey { path: "hello.protocol", key: "major" }` |
| `reject_duplicate_service_key.frame.hex` | `service` 重复 `group_name` | `DuplicateKey` |
| `reject_duplicate_envelope_key.frame.hex` | 内层消息信封重复 `type` | `DuplicateKey { path: "envelope", key: "type" }` |
| `reject_session_heartbeat_zero_seq.frame.hex` | `session.heartbeat` 的 `seq=0` | `NonPositiveHeartbeatSeq` |
| `reject_session_ready_protocol_2_0.frame.hex` | `session.ready` 选定协议 2.0 | `UnsupportedProtocolVersion { version: 2.0 }` |
| `reject_service_reject_unknown_code.frame.hex` | `service.reject` 未知拒绝码 `teapot` | `Decode` |
| `reject_relation_revoke_missing_grants.frame.hex` | `relation.revoke` 缺 `grants` | `InvalidShape` |
| `reject_relation_revoke_empty_grants.frame.hex` | `relation.revoke` 的 `grants=[]` | `InvalidShape` |
| `reject_directory_sync_bad_grant_id.frame.hex` | `directory.sync` 的 `grant_id` 长度非法 | `InvalidGrantId` |
| `reject_tcp_open_missing_entry_id.frame.hex` | `tcp.open` 缺 `entry_id` | `Decode` |
| `reject_tcp_open_empty_entry_id.frame.hex` | `entry_id` 为空串 | `EmptyField { field: "tcp.open.entry_id" }` |
| `reject_tcp_open_long_entry_id.frame.hex` | `entry_id` 为 257 字节 | `FieldTooLong { field: "tcp.open.entry_id", max: 256 }` |
| `reject_tcp_open_bad_grant_id.frame.hex` | `grant_id` 长度不足 64 | `InvalidGrantId` |
| `reject_tcp_open_positional_body.frame.hex` | `tcp.open` 的 `body` 为位置数组 | `InvalidShape { path: "tcp.open.body", expected: "map" }` |
| `reject_tcp_open_duplicate_key.frame.hex` | `tcp.open.body` 重复 `entry_id` | `DuplicateKey` |
| `reject_tcp_accept_body_array.frame.hex` | `tcp.accept` 的 `body` 为空数组 | `InvalidShape { path: "tcp.accept.body", expected: "map" }` |
| `reject_tcp_reject_unknown_code.frame.hex` | `tcp.reject` 的 `code=teapot` | `Decode` |

## 入网控制样本

入网消息与节点 Ready 消息使用独立 codec 与外信封标识，不得混用。正例要求解码/重编码与帧字节一致；入网消息体严格校验已知字段集合，未知字段拒绝。

| 文件 | 类型 | 说明 | 预期 |
|---|---|---|---|
| `enroll_request.frame.hex` | 正向 | `enroll.request`，mutual，协议 1.0，提供 issuer→applicant 申请者边 | 解码/重编码一致 |
| `enroll_response.frame.hex` | 正向 | `enroll.response`，pending，完整两条边 | 解码/重编码一致 |
| `enroll_confirm.frame.hex` | 正向 | `enroll.confirm`，完整两条边 | 解码/重编码一致 |
| `enroll_committed.frame.hex` | 正向 | `enroll.committed`，committed，两条 GrantResult | 解码/重编码一致；整体状态与逐边聚合一致 |
| `enroll_committed_mixed_terminal.frame.hex` | 正向 | `enroll.committed`，committed + revoked 两条边，整体 `committed` | 聚合优先级任一 committed → committed |
| `enroll_recover.frame.hex` | 正向 | `enroll.recover`，已绑定操作查询 | 解码/重编码一致 |
| `enroll_status.frame.hex` | 正向 | `enroll.status`，committed，两条 GrantResult | 解码/重编码一致 |
| `enroll_status_pending_empty.frame.hex` | 正向 | `enroll.status`，pending，`grants=[]` | 阶段 B 未准备空列表合法 |
| `enroll_status_expired_empty.frame.hex` | 正向 | `enroll.status`，expired，`grants=[]` | 从未准备过期空列表合法 |
| `enroll_error.frame.hex` | 正向 | `enroll.error`，`invalid_token` | 解码/重编码一致 |
| `enroll_request_v1_1_known.frame.hex` | 正向 / 钳制 | `enroll.request`，协议 1.1，字段集合完全为已知 1.0 | codec 接受并保留协议 1.1；服务端可钳制到 1.0 处理 |
| `reject_enroll_bad_version.frame.hex` | 拒绝 / 版本 | 协议 2.0 | `UnsupportedVersion { version: 2.0 }` |
| `reject_enroll_major_zero.frame.hex` | 拒绝 / 版本 | 协议 0.1 | `UnsupportedVersion { version: 0.1 }` |
| `reject_enroll_wrong_envelope.frame.hex` | 拒绝 / 外层 | 使用节点外信封 | `UnsupportedEnvelope` |
| `reject_enroll_positional_envelope.frame.hex` | 拒绝 / 外层 | `message` 为位置数组 | `UnsupportedEnvelope` |
| `reject_enroll_body_array.frame.hex` | 拒绝 / 形状 | 内层 `body` 为数组 | `InvalidShape` |
| `reject_enroll_unknown_type.frame.hex` | 拒绝 / 类型 | 未知入网类型 `enroll.future` | `UnknownMessageType` |
| `reject_enroll_unknown_field.frame.hex` | 拒绝 / 字段 | 协议 1.1 `enroll.request` 含未知字段 | `UnknownField`（服务端按不支持版本拒绝） |
| `reject_enroll_mutual_no_offer.frame.hex` | 拒绝 / 字段 | mutual `enroll.request` 的 `grants=[]` | `Validation`（需恰一条申请者边） |
| `reject_enroll_confirm_duplicate_grant.frame.hex` | 拒绝 / 字段 | `enroll.confirm` 重复同一 grant | `Validation` |
| `reject_enroll_bad_grant_id.frame.hex` | 拒绝 / 字段 | `grant_id=abcd` | `Validation` |
| `reject_enroll_unknown_error_code.frame.hex` | 拒绝 / 解码 | `code=unknown_code` | `Decode` |
| `reject_enroll_status_empty_committed.frame.hex` | 拒绝 / 聚合 | `enroll.status` committed 且 `grants=[]` | `Validation` |
| `reject_enroll_status_mixed.frame.hex` | 拒绝 / 聚合 | pending 与 committed 逐边混合 | `Validation` |
| `reject_enroll_status_aggregate_mismatch.frame.hex` | 拒绝 / 聚合 | 整体 pending 但逐边全 committed | `Validation` |
| `reject_enroll_committed_state_mismatch.frame.hex` | 拒绝 / 聚合 | 整体 revoked 但逐边全 committed | `Validation` |
| `reject_enroll_committed_empty.frame.hex` | 拒绝 / 聚合 | `enroll.committed` 空列表 | `Validation` |
| `reject_enroll_committed_pending.frame.hex` | 拒绝 / 聚合 | `enroll.committed` 整体 pending | `Validation` |

## 旧平铺固定拒绝输入（`legacy_*`）

旧版节点与入网平铺帧（无外信封、含旧协议次版本与旧能力值）按原字节保留为 `legacy_*.frame.hex`，覆盖旧 `hello_v1_0`、`hello_v1_1`、`hello_v1_2_tcp2/3/4/tcp_complete`、`hello_v2_0`、`session_ready`、`session_heartbeat`、目录/健康/调用/TCP/撤销/服务消息、全部旧入网正反例、旧 `reject_session_ready_protocol_1_0` 与旧字段/形状反例。它们只用于验证新端在外层校验阶段 fail-closed 拒绝且不进入内层逻辑，不得作为兼容实现、版本协商或能力启用证据；其中旧 `reject_session_ready_protocol_1_0` 的目标语义已由 `reject_session_ready_protocol_2_0.frame.hex` 与 `session_ready.frame.hex`（1.0 正例）替代。
