# 节点协议消息样本

阶段编号来自[2026-12-14-NexCab开发计划.md](../../development/2026-12-14-NexCab开发计划.md)。

包含 CAB-004 协议 1.0 实现基线样本、按已批准设计同步的协议 1.1 契约样本，以及待评审的协议 1.2 TCP 服务共享草案样本。每个文件保存完整帧（4 字节大端长度 + MessagePack 负载）的小写十六进制文本，允许空白换行。正向样本按规范确定性 MessagePack 编码生成，现有 1.0 测试要求解码后重编码字节完全一致；拒绝样本用于锁定畸形、超限与不兼容输入的拒绝行为。

规范与字段定义见[节点协议帧规范](../2026-12-14-NexCab节点协议帧规范.md)，版本与能力协商见[协议版本兼容表](../2026-12-14-协议版本兼容表.md)，1.0 自动化测试位于 `crates/protocol/tests/node_protocol.rs` 与 `crates/daemon/tests/directory_store.rs`。

**验证边界**：1.1 样本中 `session.ready`/`session.heartbeat` 正反例已由 CAB-010 加入仓库 codec 测试（`crates/protocol/tests/session_protocol.rs`），`directory.sync`/`directory.update` 的 1.1 正反例已由 CAB-012 加入 `crates/protocol/tests/directory_protocol.rs`，`health.report` 的 1.1 正例与 `report_seq`/`grant_id` 校验由 CAB-013 加入 `crates/protocol/tests/health_protocol.rs`，`service.invoke`/`service.accept`/`service.reject` 正反例由 CAB-014 加入 `crates/protocol/tests/service_protocol.rs`，`relation.revoke` 两正例与缺/空 `grants` 反例由 CAB-015 加入 `crates/protocol/tests/session_protocol.rs`（控制流分发与本地撤销另见 `crates/daemon/tests/session_handshake.rs`、`revocation_store.rs`、`invoke_gateway.rs`）；必须区分三类验证：

- **字节往返检查**：16/16 帧十六进制、4 字节大端长度及独立 MessagePack 解码/重编码字节往返通过；这是格式检查，不是仓库 codec 或协议实现验证。
- **契约检查**：10 个正例的字段与方向、6 个反例分别命中零序号、session.ready 选 1.0、未知拒绝码、缺失/空 grants、非法 grant_id 等约束；反例结论来自契约核对，不是仓库 codec 拒绝。
- **仓库 codec 现状（CAB-015 后）**：`session_ready.frame.hex`、`session_heartbeat.frame.hex`、`directory_sync_v1_1.frame.hex`、`directory_update_v1_1.frame.hex`、`health_report_v1_1.frame.hex`、`service_invoke.frame.hex`、`service_invoke_v1_1.frame.hex`、`service_accept.frame.hex`、`service_reject.frame.hex`、`relation_revoke.frame.hex`、`relation_revoke_dual.frame.hex` 解码/重编码字节一致；`reject_session_ready_protocol_1_0.frame.hex`、`reject_session_heartbeat_zero_seq.frame.hex`、`reject_directory_sync_bad_grant_id.frame.hex` 按校验错误拒绝，`reject_service_reject_unknown_code.frame.hex` 按 `Decode` 拒绝，`reject_relation_revoke_missing_grants.frame.hex`、`reject_relation_revoke_empty_grants.frame.hex` 按 `InvalidShape` 拒绝（`session_protocol` 11 项 + `directory_protocol` 4 项 + `health_protocol` 3 项 + `service_protocol` 8 项）。目录消息、健康报告、`service.invoke` 与 `relation.revoke` 的格式已在 codec 校验，授权绑定与会话门禁由 CAB-012 `daemon::directory_sync`、CAB-013 `daemon::health`/`daemon::peer`、CAB-014 `daemon::invoke` 与 CAB-015 `daemon::peer`/`daemon::node`/`daemon::invoke`/`daemon::enrollment` 实现。

| 文件 | 类型 | 说明 | 预期 |
|---|---|---|---|
| `hello_v1_0.frame.hex` | 正向 / 兼容 | `hello`，节点 `a3f8…4567`，协议 1.0，能力 `file.transfer:[1,2]`、`tcp:[1,2]` | 解码/重编码一致 |
| `hello_v1_1.frame.hex` | 正向 / 兼容 | `hello`，协议 1.1，能力 `file.transfer:[2]`、`tcp:[2,3]` | 与 1.0 兼容，协商 1.0；能力选 `file.transfer:2`、`tcp:2` |
| `hello_v2_0.frame.hex` | 兼容拒绝 | `hello`，协议 2.0，空能力 | 消息可解码，协议协商 `IncompatibleMajor` |
| `hello_v1_2_tcp_complete.frame.hex` | 正向 / 1.2 握手 | `hello`，协议 1.2，能力 `file.transfer:[2]`、`tcp:[3]`、`tcp.complete:[1]` | 解码/重编码字节一致；与本地 `tcp_capability_map()` 协商 `tcp:3, tcp.complete:1` 后启用 TCP（`crates/protocol/tests/tcp_protocol.rs`） |
| `directory_sync.frame.hex` | 正向 | 目录完整快照请求 | 解码/重编码一致 |
| `directory_update.frame.hex` | 正向 / SQLite 样本 | 来源 `gpu-01` 版本 7，两个服务（`ollama-http` HTTP 与 `webui-tcp` TCP） | 解码/重编码一致；SQLite 重启往返一致；不含 `upstream` |
| `service_invoke.frame.hex` | 正向 | `service_path: /v1/chat/completions` | 解码/重编码一致 |
| `health_report.frame.hex` | 正向 | 目录版本 7 下 `ollama-http=healthy`、`webui-tcp=unhealthy` | 解码/重编码一致 |
| `unlink_notify.frame.hex` | 正向 | 通知节点 `b4e9…4567` 移除关系 | 解码/重编码一致 |
| `reject_oversized_frame.hex` | 帧拒绝 | 仅 4 字节头部，声明 `MAX_NODE_FRAME_BYTES + 1` | `FrameTooLarge`，不分配负载 |
| `reject_empty_frame.hex` | 帧拒绝 | 声明长度 0 | `EmptyPayload` |
| `reject_truncated_frame.hex` | 帧拒绝 | `hello_v1_0` 完整帧去掉末尾 2 字节 | `Truncated` |
| `reject_malformed_msgpack.frame.hex` | 消息拒绝 | 负载为保留标记 `0xc1` | `Decode` |
| `reject_unknown_type.frame.hex` | 消息拒绝 | `type: future.message` | `UnknownMessageType` |
| `reject_missing_field.frame.hex` | 消息拒绝 | `hello` 缺少必需字段 | `Decode` |
| `reject_trailing_bytes.frame.hex` | 消息拒绝 | 合法 `hello` 后追加 `0x00` | `TrailingBytes { remaining: 1 }` |
| `reject_zero_capability_version.frame.hex` | 消息拒绝 | `hello` 能力 `tcp:[0]` | `Capability(NonPositiveVersion)` |
| `reject_invalid_endpoint.frame.hex` | 消息拒绝 | `tcp_port` 服务携带 `endpoint` 字符串 | `UnexpectedTcpEndpoint` |
| `hello_ipv6.frame.hex` | 正向 / 地址 | `hello`，地址 `[2001:db8::1]:7040` 与 `127.0.0.1:7040` | 解码/重编码一致 |
| `hello_unknown_fields.frame.hex` | 兼容 | 信封、消息体与 `protocol` 含未知字段（数组/映射/nil 值） | 忽略未知字段，已知字段等于 `hello_v1_0`，重编码回到规范字节 |
| `directory_update_unknown_fields.frame.hex` | 兼容 | 消息体、条目与 `service` 含未知字段（含 `upstream`） | 已知字段等于 `directory_update`，重编码不含 `upstream` |
| `reject_envelope_array.frame.hex` | 形状拒绝 | 顶层信封编码为数组 `["hello", body]` | `InvalidShape { path: "envelope", expected: "map" }` |
| `reject_array_body.frame.hex` | 形状拒绝 | `directory.sync` 消息体为空数组 `[]`（冒充空映射） | `InvalidShape { path: "directory.sync.body", expected: "map" }` |
| `reject_positional_protocol.frame.hex` | 形状拒绝 | `hello.protocol` 编码为位置数组 `[1,0]` | `InvalidShape { path: "hello.protocol", expected: "map" }` |
| `reject_positional_service.frame.hex` | 形状拒绝 | `directory.update` 的 `service` 编码为位置数组 | `InvalidShape { path: "directory.update.entries[].service", expected: "map" }` |
| `reject_positional_entry.frame.hex` | 形状拒绝 | `entries` 元素编码为位置数组 | `InvalidShape { path: "directory.update.entries[]", expected: "map" }` |
| `reject_tcp_endpoint_nil.frame.hex` | 字段拒绝 | `tcp_port` 服务带 `endpoint: nil` 键 | `UnexpectedTcpEndpoint`（出现该键即拒绝） |
| `reject_http_endpoint_nil.frame.hex` | 字段拒绝 | `http_path` 服务带 `endpoint: nil` 键 | `MissingHttpEndpoint` |
| `reject_invalid_address_hostname.frame.hex` | 地址拒绝 | 地址 `example.com:7040` | `InvalidAddress { index: 0 }` |
| `reject_invalid_address_unbracketed_ipv6.frame.hex` | 地址拒绝 | 地址 `2001:db8::1:7040`（未加方括号） | `InvalidAddress { index: 0 }` |
| `reject_invalid_address_zero_port.frame.hex` | 地址拒绝 | 地址 `192.168.1.10:0` | `InvalidAddress { index: 0 }` |
| `reject_invalid_address_unspecified.frame.hex` | 地址拒绝 | 地址 `0.0.0.0:7040`（通配地址） | `InvalidAddress { index: 0 }` |
| `reject_duplicate_capability_zero_first.frame.hex` | 重复键拒绝 | 能力 `tcp:[0]` 在前、`file.transfer:[1,2]`、`tcp:[1,2]` 在后 | `DuplicateKey { path: "hello.capabilities", key: "tcp" }` |
| `reject_duplicate_capability_zero_last.frame.hex` | 重复键拒绝 | 能力 `file.transfer:[1,2]`、`tcp:[1,2]` 在前，重复 `tcp:[0]` 在后 | `DuplicateKey { path: "hello.capabilities", key: "tcp" }` |
| `reject_duplicate_capability_conflict_1_first.frame.hex` | 重复键拒绝 | 冲突合法列表 `tcp:[1]` 在前、`tcp:[2]` 在后 | `DuplicateKey { path: "hello.capabilities", key: "tcp" }` |
| `reject_duplicate_capability_conflict_2_first.frame.hex` | 重复键拒绝 | 冲突合法列表 `tcp:[2]` 在前、`tcp:[1]` 在后 | `DuplicateKey { path: "hello.capabilities", key: "tcp" }` |
| `reject_duplicate_protocol_key.frame.hex` | 重复键拒绝 | `protocol` 重复 `major`（1 后 0） | `DuplicateKey { path: "hello.protocol", key: "major" }` |
| `reject_duplicate_service_key.frame.hex` | 重复键拒绝 | `service` 重复 `group_name` | `DuplicateKey { path: "directory.update.entries[].service", key: "group_name" }` |
| `reject_duplicate_envelope_key.frame.hex` | 重复键拒绝 | 信封重复 `type` | `DuplicateKey { path: "envelope", key: "type" }` |

## 1.2 TCP 转发契约样本

协议 1.2 的 `tcp.open`、`tcp.accept`、`tcp.reject`、`tcp.reject(overloaded)`、`hello_v1_2_tcp2`、`hello_v1_2_tcp3`、`hello_v1_2_tcp4` 与 `reject_tcp_*` 样本以十六进制内嵌在 `crates/protocol/tests/tcp_protocol.rs` 中核对（设计文件集中的独立十六进制文件随集成分支合并）；仓库已提供 `hello_v1_2_tcp_complete.frame.hex` 覆盖完成标记能力协商。TCP 启用要求协商协议 1.2+、`tcp:3` 且 `tcp.complete:1`；仅 `tcp:[3]`（如 `hello_v1_2_tcp3`）或缺 `tcp.complete` 时在开通道前禁用 TCP。

## 1.1 契约样本

以下样本覆盖已批准协议 1.1 的新消息、新增字段、握手与错误边界，均为完整帧（含 4 字节大端长度头）的 MessagePack 映射编码；`session.ready`/`session.heartbeat` 正反例已由 CAB-010 验证，其余未实现前不得当作代码验收证据。其独立字节往返、契约检查与仓库 codec 现状见上文“验证边界”。

| 文件 | 类型 | 说明 | 预期 |
|---|---|---|---|
| `session_ready.frame.hex` | 正向 / 握手 | `session.ready`，选定协议 1.1，能力 `file.transfer:2`、`tcp:2` | 已实现（CAB-010）：解码/重编码字节一致；与双方协商结果一致后进入 Ready |
| `session_heartbeat.frame.hex` | 正向 / 心跳 | `session.heartbeat`，会话首个 `seq=1` | 已实现（CAB-010）：解码/重编码字节一致；CAB-011 `daemon::peer` 每 30 秒发送、接收有效心跳刷新 90 秒 TTL |
| `directory_sync_v1_1.frame.hex` | 正向 / 目录 | 1.1 `directory.sync` 带 `grant_id` | 解码/重编码一致；绑定同一 grant 的响应 |
| `directory_update_v1_1.frame.hex` | 正向 / 目录 | 1.1 `directory.update`，来源 `gpu-01` 版本 7 加 `grant_id` | 解码/重编码一致；水位与同版语义；不含 `upstream` |
| `service_invoke_v1_1.frame.hex` | 正向 / 调用 | 1.1 `service.invoke`，登记路径 `/v1/chat/completions` 加 `grant_id` | 已实现（CAB-014）：解码/重编码一致；`service_path` 保持登记路径 |
| `health_report_v1_1.frame.hex` | 正向 / 健康 | 1.1 `health.report`，目录版本 7，`report_seq=3`，`grant_id` | 解码/重编码一致；仅展示，不刷新节点 TTL |
| `service_accept.frame.hex` | 正向 / 应答 | `service.accept` 空映射 `{}` | 已实现（CAB-014）：解码/重编码一致；accept 后切换 HTTP 字节流 |
| `service_reject.frame.hex` | 正向 / 应答 | `service.reject`，`code=unauthorized` | 已实现（CAB-014）：解码/重编码一致；映射 HTTP 403 |
| `relation_revoke.frame.hex` | 正向 / 撤销 | `relation.revoke`，发送者 B 撤销 B→A 的 `grant_id` | 解码/重编码一致；仅匹配边生效 |
| `relation_revoke_dual.frame.hex` | 正向 / 撤销 | `relation.revoke` 默认双向，两条边各自 `grant_id` | 解码/重编码一致；逐边处理，不按 peer 全删 |
| `reject_session_heartbeat_zero_seq.frame.hex` | 拒绝 / 心跳 | `session.heartbeat` 的 `seq=0` | 已实现（CAB-010）：`ValidationError::NonPositiveHeartbeatSeq` |
| `reject_session_ready_protocol_1_0.frame.hex` | 拒绝 / 握手 | `session.ready` 选定协议 1.0 | 已实现（CAB-010）：`ValidationError::UnsupportedProtocolVersion` |
| `reject_service_reject_unknown_code.frame.hex` | 拒绝 / 应答 | `service.reject` 未知拒绝码 `teapot` | 已实现（CAB-014）：按 `Decode` 拒绝未知拒绝码 |
| `reject_relation_revoke_missing_grants.frame.hex` | 拒绝 / 撤销 | `relation.revoke` 缺 `grants` | 拒绝：缺少必需字段/协议错误 |
| `reject_relation_revoke_empty_grants.frame.hex` | 拒绝 / 撤销 | `relation.revoke` 的 `grants=[]` | 拒绝：默认双向也必须逐边带 ID |
| `reject_directory_sync_bad_grant_id.frame.hex` | 拒绝 / 目录 | `directory.sync` 的 `grant_id` 长度非法 | 拒绝：授权 ID 必须为 64 位十六进制 |

入网控制消息样本由 CAB-009 按 `crates/protocol/src/enrollment.rs` 固定并纳入 `crates/protocol/tests/enrollment_protocol.rs`：7 个正例样本要求解码/重编码字节一致且帧字节一致；7 个反例样本分别验证协议 1.0、mutual 无申请者边、确认重复 grant、非法 grant_id、未知错误码、未知消息类型与位置信封拒绝。入网消息与 Ready `NodeMessage` 分属独立模块，不得混用。

## 入网控制样本

以下样本为完整节点帧（4 字节大端长度 + 命名 MessagePack 负载），由 `crates/protocol/src/enrollment.rs` 定义并由 `crates/protocol/tests/enrollment_protocol.rs` 验证；正例要求解码/重编码与帧字节一致，反例要求对应错误类别。

| 文件 | 类型 | 说明 | 预期 |
|---|---|---|---|
| `enroll_request.frame.hex` | 正向 / 入网 | `enroll.request`，mutual，提供 issuer→applicant 申请者自有边 | 解码/重编码一致；服务端校验后进入 pending 准备 |
| `enroll_response.frame.hex` | 正向 / 入网 | `enroll.response`，pending，完整两条边（按边排序） | 解码/重编码一致；申请者据此确认 |
| `enroll_confirm.frame.hex` | 正向 / 入网 | `enroll.confirm`，完整两条边 | 解码/重编码一致；必须与 response 完全一致 |
| `enroll_committed.frame.hex` | 正向 / 入网 | `enroll.committed`，committed，两条 GrantResult | 解码/重编码一致；committed 才可激活本地关系 |
| `enroll_recover.frame.hex` | 正向 / 入网恢复 | `enroll.recover`，已绑定操作查询 | 解码/重编码一致；仅已绑定公钥可用 |
| `enroll_status.frame.hex` | 正向 / 入网恢复 | `enroll.status`，committed，两条 GrantResult | 解码/重编码一致；返回当前状态不重放旧成功 |
| `enroll_error.frame.hex` | 正向 / 入网错误 | `enroll.error`，`invalid_token` | 解码/重编码一致 |
| `reject_enroll_bad_version.frame.hex` | 拒绝 / 入网 | `enroll.request` 使用协议 1.0 | 拒绝：入网消息要求协议 ≥1.1 |
| `reject_enroll_mutual_no_offer.frame.hex` | 拒绝 / 入网 | mutual `enroll.request` 的 `grants=[]` | 拒绝：必须恰好提供一条申请者边 |
| `reject_enroll_confirm_duplicate_grant.frame.hex` | 拒绝 / 入网 | `enroll.confirm` 重复同一 grant | 拒绝：重复 grant/边 |
| `reject_enroll_bad_grant_id.frame.hex` | 拒绝 / 入网 | 申请者边 `grant_id=abcd` | 拒绝：grant_id 必须 64 位小写 hex |
| `reject_enroll_unknown_error_code.frame.hex` | 拒绝 / 入网 | `enroll.error.code=unknown_code` | 拒绝：未知错误码 |
| `reject_enroll_unknown_type.frame.hex` | 拒绝 / 入网 | 未知入网类型 `enroll.future` | 拒绝：未知消息类型 |
| `reject_enroll_positional_envelope.frame.hex` | 拒绝 / 入网 | 顶层信封编码为位置数组 | 拒绝：必须为命名映射信封 |

## 协议 1.2 TCP 服务共享草案样本

以下样本随 [TCP 服务共享映射与通信协议](../../architecture/2026-12-18-TCP服务共享映射与通信协议.md) 设计提案提交，属于协议 1.2 契约草案，尚未批准、尚未实现。每个文件保存完整帧（4 字节大端长度 + 确定性命名 MessagePack 负载）的小写十六进制文本。`tcp.open`、`tcp.accept`、`tcp.reject` 是 1.2 新增消息；三个 1.2 `hello` 样本用于版本与能力门禁。

| 文件 | 类型 | 说明 | 预期 |
|---|---|---|---|
| `hello_v1_2_tcp3.frame.hex` | 正向 / 握手 | `hello`，协议 1.2，能力 `file.transfer:[2]`、`tcp:[3]` | 解码/重编码一致；与本端 1.2 且 `tcp:[3]` 协商得 1.2 与 `tcp:3`；与仅 1.1 本端协商得 1.1 |
| `hello_v1_2_tcp2.frame.hex` | 正向 / 门禁 | `hello`，协议 1.2，能力 `file.transfer:[2]`、`tcp:[2]` | 解码/重编码一致；与本端 `tcp:[3]` 无共同版本，1.2 会话仍停用 TCP |
| `hello_v1_2_tcp4.frame.hex` | 正向 / 门禁 | `hello`，协议 1.2，能力 `file.transfer:[2]`、`tcp:[4]` | 解码/重编码一致；与本端 `tcp:[3]` 无共同版本→TCP 停用，不得从共同支持未知 `tcp:4` 推定支持 3；只有协商结果 `tcp == 3` 才启用 |
| `tcp_open.frame.hex` | 正向 / 请求 | `tcp.open`，`entry_id=webui-tcp`，`grant_id` 为 64 位小写十六进制 | 1.2 codec 解码/重编码一致；字段形状与不变量通过 |
| `tcp_accept.frame.hex` | 正向 / 应答 | `tcp.accept` 空映射 `{}` | 1.2 codec 解码/重编码一致；随后同一通道为原始 TCP 字节流 |
| `tcp_reject.frame.hex` | 正向 / 应答 | `tcp.reject`，`code=unauthorized` | 1.2 codec 解码/重编码一致；入口关闭本地连接并记录拒绝码 |
| `tcp_reject_overloaded.frame.hex` | 正向 / 应答 | `tcp.reject`，`code=overloaded` | 覆盖并发预算耗尽的拒绝码 |
| `reject_tcp_open_missing_entry_id.frame.hex` | 拒绝 / 请求 | `tcp.open` 缺 `entry_id` | 拒绝：缺少必需字段，`Decode` |
| `reject_tcp_open_empty_entry_id.frame.hex` | 拒绝 / 请求 | `entry_id` 为空串 | 拒绝：`EmptyField { field: "tcp.open.entry_id" }` |
| `reject_tcp_open_long_entry_id.frame.hex` | 拒绝 / 请求 | `entry_id` 为 257 字节 | 拒绝：`FieldTooLong { field: "tcp.open.entry_id", max: 256 }` |
| `reject_tcp_open_bad_grant_id.frame.hex` | 拒绝 / 请求 | `grant_id` 长度不足 64 | 拒绝：`InvalidGrantId { field: "grant_id" }` |
| `reject_tcp_open_positional_body.frame.hex` | 拒绝 / 形状 | `tcp.open` 的 `body` 编码为位置数组 | 拒绝：`InvalidShape { path: "tcp.open.body", expected: "map" }` |
| `reject_tcp_open_duplicate_key.frame.hex` | 拒绝 / 形状 | `tcp.open.body` 重复 `entry_id` 键 | 拒绝：`DuplicateKey { path: "tcp.open.body", key: "entry_id" }` |
| `reject_tcp_accept_body_array.frame.hex` | 拒绝 / 形状 | `tcp.accept` 的 `body` 编码为空数组 | 拒绝：`InvalidShape { path: "tcp.accept.body", expected: "map" }` |
| `reject_tcp_reject_unknown_code.frame.hex` | 拒绝 / 应答 | `tcp.reject` 的 `code=teapot` | 拒绝：未知枚举，`Decode`（与 `service.reject` 一致） |

验证边界（协议 1.2 尚未实现）：

- **独立字节往返**：15/15 帧的十六进制、4 字节大端长度与独立 MessagePack 解码/重编码字节往返通过；这是格式检查，不是仓库 codec 或实现验证。
- **仓库 codec 现状（协议 1.1 codec）**：`hello_v1_2_tcp3.frame.hex`、`hello_v1_2_tcp2.frame.hex` 与 `hello_v1_2_tcp4.frame.hex` 可解码且重编码字节一致；用现有版本与能力协商函数核验，1.2 `hello` 与本端 1.2 协商得 1.2、与本端 1.1 得 1.1，`tcp:[3]` 对 `tcp:[3]` 得 `tcp:3`，`tcp:[1,2]` 对 `tcp:[3]`、`tcp:[3]` 对 `tcp:[2]` 与 `tcp:[3]` 对 `tcp:[4]` 均无共同版本（TCP 停用）；另按契约校验了 `tcp:[3,4]` 对 `tcp:[3,4]` 协商选中 4 时 `tcp != 3`，门禁判为停用而非按 3 启用。其余 12 个 `tcp.*` 样本在当前 1.1 codec 一律返回 `UnknownMessageType`：旧 codec 不接受 1.2 新消息，符合 1.1 会话不开放该消息；它们的 1.2 字段校验与反例错误类别是契约预期，待实现任务加入 codec 测试后另行取证，不得当作当前 codec 行为。
- **既有相关样本复核**：`reject_tcp_endpoint_nil.frame.hex` 与 `reject_invalid_endpoint.frame.hex` 仍为 `UnexpectedTcpEndpoint`，`reject_service_reject_unknown_code.frame.hex` 为 `Decode`，`reject_directory_sync_bad_grant_id.frame.hex` 为 `InvalidGrantId`，`reject_zero_capability_version.frame.hex` 为能力非正版本；`directory_update_v1_1.frame.hex` 中的 `tcp_port` 条目无 `endpoint` 且不含 `upstream`，`service_invoke_v1_1.frame.hex` 保持登记 HTTP 路径语义。
- **分角色应答对应**：`tcp_reject.frame.hex`（`unauthorized`）与 `tcp_reject_overloaded.frame.hex`（`overloaded`）是 owner 在满足协议协商层（1.2 且协商 `tcp == 3`）且通道仍可写的会话上的 `tcp.reject` 应答（含撤销后的 `unauthorized`）；不兼容会话（1.1 或协商 `tcp != 3`）收到 `tcp.open` 时不写任何应答帧、按协议错误关闭，因此无对应样本；入口侧投影/授权不满足时入口不打开通道、不发帧，也无样本。
- 映射断言与协议会话断言（M1～M10、P1～P10 及 R3 新增的 M8a～M8c、P1c、P4b、P7b）见设计文档；本批样本不声明任何产品实现、跨机或 Windows 实机验收。
