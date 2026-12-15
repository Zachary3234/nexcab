# 节点协议消息样本

阶段编号来自[2026-12-14-NexCab开发计划.md](../../development/2026-12-14-NexCab开发计划.md)。

CAB-004 协议 1.0 的帧样本，每个文件保存完整帧（4 字节大端长度 + MessagePack 负载）的小写十六进制文本，允许空白换行。正向样本由实现按规范编码生成，测试要求解码后重编码字节完全一致；拒绝样本用于锁定畸形、超限与不兼容输入的拒绝行为。

规范与字段定义见[节点协议帧规范](../2026-12-14-NexCab节点协议帧规范.md)，版本与能力协商见[协议版本兼容表](../2026-12-14-协议版本兼容表.md)，自动化测试位于 `crates/protocol/tests/node_protocol.rs` 与 `crates/daemon/tests/directory_store.rs`。

| 文件 | 类型 | 说明 | 预期 |
|---|---|---|---|
| `hello_v1_0.frame.hex` | 正向 / 兼容 | `hello`，节点 `a3f8…4567`，协议 1.0，能力 `file.transfer:[1,2]`、`tcp:[1,2]` | 解码/重编码一致 |
| `hello_v1_1.frame.hex` | 正向 / 兼容 | `hello`，协议 1.1，能力 `file.transfer:[2]`、`tcp:[2,3]` | 与 1.0 兼容，协商 1.0；能力选 `file.transfer:2`、`tcp:2` |
| `hello_v2_0.frame.hex` | 兼容拒绝 | `hello`，协议 2.0，空能力 | 消息可解码，协议协商 `IncompatibleMajor` |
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
