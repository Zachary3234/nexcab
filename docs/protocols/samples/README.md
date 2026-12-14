# 节点协议消息样本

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
| `reject_invalid_endpoint.frame.hex` | 消息拒绝 | `tcp_port` 服务携带 `endpoint` | `UnexpectedTcpEndpoint` |
