# nexcab-transport

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`，文档整理时 main HEAD `9a34deccf0b3ba54e59c94aeb289e0f670c613c4`（2026-12-14）。Linux 实际测试通过；Windows 目标仅编译链接，真机运行未验证。

## 职责与边界

`nexcab-transport` 是 CAB-003 交付的**节点间 SSH 传输原型**：主动端通过一条 TCP 连接与被动端建立 SSH 会话，双方以 Ed25519 节点密钥做 `publickey` 认证；认证完成后任一端都可以在会话内按需开通新的 SSH `session` 通道作为双向业务流，对端通过 `accept_stream` 取得对应流。

边界之外：

- 业务流内的 `service.invoke` 元数据、`hello` 握手、协议版本/能力协商与错误帧属于 CAB-004 `nexcab-protocol` 和 CAB-010，尚未接入本 crate；
- 节点关系/授权管理（invite/link/unlink、撤销）属于 CAB-009/CAB-015；本 crate 只按配置的授权公钥列表或固定 host key 做 SSH 认证；
- 对端状态机、地址重解析、退避与重连属于 CAB-011；本 crate 不保存会话状态或自动重连；
- 网关 HTTP 转发、TCP 监听转发与目录同步分别属于 `nexcab-gateway`、CAB-016、CAB-012。

## 适用场景与调用方式

- CAB-003/CAB-008 阶段的集成测试与后续节点会话层通过 `ServerConfig` + `TransportListener` 接受连接、通过 `ClientConfig` + `dial` 建立会话；
- 每条已认证的 `TransportSession` 可并发承载多个 `TransportStream`，任何一端都可主动 `open_stream()`，不需要控制通道协调对端开流；
- 流对象实现 Tokio `AsyncRead + AsyncWrite`，可承载未来业务帧或测试回显。

```rust
use nexcab_transport::{ClientConfig, NodeKeypair, ServerConfig, TransportListener, dial};

async fn example(addr: std::net::SocketAddr) -> Result<(), nexcab_transport::TransportError> {
    let server_key = NodeKeypair::generate()?;
    let client_key = NodeKeypair::generate()?;

    // Passive side: host key plus the authorized peer public keys.
    let listener = TransportListener::bind(
        addr,
        ServerConfig::new(
            server_key.private_key().clone(),
            vec![client_key.public_key().clone()],
        ),
    )
    .await?;

    // Active side: node key plus the pinned peer host key. Dial the actual
    // bound address (supports port 0); drive dial and accept concurrently so
    // the server can accept the TCP connection within the handshake deadline.
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    );
    let listen_addr = listener.local_addr()?;
    let (client_result, server_result) = tokio::join!(dial(listen_addr, config), listener.accept());
    let client_session = client_result?;
    let mut server_session = server_result?;

    // Either side can open a business stream on demand.
    let client_stream = client_session.open_stream().await?;
    let server_stream = server_session.accept_stream().await;
    assert!(server_stream.is_some(), "peer opened a stream");
    let _ = (client_stream, server_stream);
    Ok(())
}
```

## 主要公开接口

| 接口 | 说明 |
|---|---|
| `NodeKeypair` | `generate()` 生成随机 Ed25519 密钥；`from_private_key`、`public_key`、`private_key`、`fingerprint()`（OpenSSH `SHA256:` 指纹）、`from_openssh(pem)`（只接受 Ed25519）、`write_openssh(writer)`、`is_ed25519()`、`node_id()`（公钥 SHA-256 指纹的 64 位小写 hex）；`Debug` 不输出私钥材料 |
| `ServerConfig` | `new(host_key, authorized_client_keys)`、`with_handshake_timeout(Duration)`；默认握手超时 10 秒（`DEFAULT_HANDSHAKE_TIMEOUT`），只对已接入 TCP 连接后的 SSH 握手与认证计时 |
| `TransportListener` | `bind(addr, config)`、`local_addr()`、`accepted_connections()`、`accept()`（先等待 TCP 连接接入，再等待 SSH 握手与认证完成返回 `TransportSession`；接入前的等待不受默认 10 秒握手超时限制） |
| `ClientConfig` | `new(client_key, expected_server_key)`、`with_handshake_timeout(Duration)` |
| `dial(addr, config)` | 建立 TCP 连接、执行 SSH 握手、校验固定 host key、以节点密钥认证并返回 `TransportSession`；从发起 TCP 连接起共享同一绝对截止时间（默认 10 秒） |
| `TransportSession` | `open_stream()`、`accept_stream()`、`is_closed()`、`close()`；Drop 时关闭底层 TCP 连接 |
| `TransportStream` | `AsyncRead + AsyncWrite`；关闭/释放只影响对应通道 |
| `TransportError` | `Io`、`Ssh`、`Key`、`UnsupportedKeyAlgorithm`、`AuthenticationRejected`、`HandshakeFailed`、`HandshakeTimeout`、`SessionClosed` |
| 常量 | `INCOMING_STREAM_QUEUE = 64`；`DEFAULT_HANDSHAKE_TIMEOUT = 10s`；认证用户名固定为 `nexcab`（内部常量） |

认证与连接语义：

- 认证只接受 `publickey` 方法；服务端只接受配置列表中精确匹配的公钥；客户端通过 `check_server_key` 校验固定的对端 host key；
- `dial` 从发起 TCP 连接起计时，TCP 连接、SSH 握手、host key 校验与认证共享同一绝对截止时间（默认 10 秒，可配置）；任一阶段超时返回 `HandshakeTimeout` 并关闭底层连接；
- `TransportListener::accept` 先等待来客 TCP 连接接入，该等待**本身没有默认 10 秒超时**（无连接时可一直等待）；TCP 接入之后才创建握手截止时间，对 SSH 握手与认证应用默认 10 秒（可通过 `ServerConfig::with_handshake_timeout` 配置）预算，接入后超时返回 `HandshakeTimeout` 并关闭底层连接；
- 每端待接收流队列容量为 64。队列满时被动端拒绝超额通道（对端收到 `CHANNEL_OPEN_FAILURE`），主动端立即关闭超额通道（对端读到 EOF），两种情况都不阻塞 SSH 事件循环，既有流可继续读写；队列排空后新通道恢复可用；
- 连接持有同步关闭句柄：拨号超时、接入后握手超时、调用方取消 `dial`/`accept` future、释放 `TransportSession` 都会关闭底层 TCP 连接，使对端在有界时间内观察到 EOF，不依赖 russh 后台任务自行退出。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出、公开类型重导出、`AUTH_USER`、`INCOMING_STREAM_QUEUE`、`TransportError` |
| [`src/keys.rs`](src/keys.rs) | `NodeKeypair`：Ed25519 生成/解析/导出、指纹与 node_id，含 4 项单元测试 |
| [`src/client.rs`](src/client.rs) | `ClientConfig`、`dial`、`ClientHandler`：主动拨号、阶段超时、固定 host key 校验、被动端开流回调 |
| [`src/server.rs`](src/server.rs) | `ServerConfig`、`TransportListener`、`ServerHandlerImpl`：监听、握手超时、授权公钥校验、认证完成信号、通道开流/拒绝 |
| [`src/session.rs`](src/session.rs) | `TransportSession`、`TransportStream`、`SessionHandle`：双向按需开流、接收队列、关闭与会话状态 |
| [`src/connection.rs`](src/connection.rs) | TCP 连接关闭句柄 `ConnectionCloser`，保证取消/超时/释放时有界关闭连接 |
| [`tests/ssh_transport.rs`](tests/ssh_transport.rs) | 13 项 Tokio 集成测试：双端并发流、单流关闭隔离、通道时序、大负载、未授权密钥、未固定 host key、握手超时、版本交换后拨号超时、取消拨号/接受、释放会话对端 EOF、重复失败拨号不积累描述符（Linux）、双向满队列隔离与恢复 |
| [`Cargo.toml`](Cargo.toml) | 依赖 `russh 0.52.1`、`tokio 1.54`（`io-util`/`net`/`rt`/`sync`/`time`）；开发依赖 tokio 额外特性 |

## 上下游依赖关系

- **依赖**：`russh 0.52.1`（SSH 协议、密钥与通道实现）与 `tokio 1.54`（异步 I/O、时间、通道）。不依赖任何工作区 crate。
- **上游调用方**：`nexcab-daemon` 直接依赖本 crate 的 `NodeKeypair` 做身份密钥编解码（`crates/daemon/src/identity.rs` 通过 `NodeKeypair::generate`/`write_openssh`/`from_openssh`/`node_id` 管理本机身份）；后续 CAB-010 会话层将直接使用本 crate 的会话/流类型。
- **不依赖**：`nexcab-protocol`、`nexcab-core`、`nexcab-platform`、`nexcab-gateway`。目前 daemon 尚未创建 `TransportListener` 或发起 `dial`，节点间网络会话流程属于后续任务。

## 已实现功能

- 单条 TCP 连接上的 SSH 会话建立、Ed25519 `publickey` 双向认证与固定 host key 校验。
- 仅授权公钥列表可认证；用户名为固定的 `nexcab`。
- 会话内任一端按需开通 `session` 通道作为业务流；`TransportStream` 读写与关闭隔离。
- 单会话多维并发流、超过初始窗口的大负载传输。
- 主动拨号自 TCP 连接起、被动端自 TCP 接入后起的握手/认证共享截止时间超时处理；超时/取消/释放时有界关闭底层连接并用同步关闭句柄使对端观察到 EOF。
- 有界待接收流队列（64）与满队列行为：被动端拒绝超额通道，主动端立即关闭超额通道，不阻塞事件循环，排空后恢复。
- `NodeKeypair` 生成、OpenSSH PEM 导出/导入、只接受 Ed25519、`node_id`/指纹派生、`Debug` 不泄露私钥。

## 部分实现 / 原型 / 未实现项

- 本 crate 是 CAB-003 的**传输原型**，不是完整节点协议栈：不包含 `hello` 握手、协议版本/能力协商（CAB-010）、业务流内 `service.invoke` 元数据（CAB-014）、控制通道消息格式或通道初始化状态机；这些由 `nexcab-protocol` 与后续会话层组合。
- 节点关系授权（invite/link/unlink、撤销、宽限期）未实现；认证仅基于静态配置授权公钥列表。
- 对端地址解析、被动/主动状态机、断线检测后的合并重连与退避（CAB-011）未实现。
- 未实现端口转发或其他通道类型，业务流直接使用 SSH `session` 通道；这与设计决策“按需开流”一致，但不是通用 SSH 转发实现。
- 未实现会话级密钥轮换、host key 变更处理或加密存储节点私钥（由 daemon 身份文件权限保护）。
- Windows 真机运行未验证；仅验证 Windows 目标编译链接。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-transport --locked
```

- 单元测试 4 项（`keys.rs`：Ed25519 往返与 node_id 稳定、非 Ed25519 拒绝、Debug 不泄露私钥、损坏/加密 PEM 拒绝）。
- 集成测试 13 项（`tests/ssh_transport.rs`），其中 `repeated_failed_dials_release_connections` 为 `target_os = "linux"` 条件测试（检查描述符不增长）；测试绑定回环端口（含端口 0，使用 `listener.local_addr()` 的实际地址并以 `tokio::join!` 并发驱动 `dial`/`accept`）并覆盖完整握手、认证、流并发、超时、取消、连接释放、满队列隔离与恢复。
- Linux：CAB-008 基线 `4404bd2` 上全部通过（workspace 316/316，见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 目标（`x86_64-pc-windows-gnu`）：仅编译链接通过；Windows 真机运行与网络行为未验证。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证。

## 已知限制

- 用户名固定为 `nexcab`，不支持配置化 SSH 用户名或其他认证方法。
- 仅支持 Ed25519 节点密钥；其他算法导入返回 `UnsupportedKeyAlgorithm`。
- 被动端对超额通道拒绝（`CHANNEL_OPEN_FAILURE`），主动端对超额通道先确认后立即关闭（依赖 russh 在回调前确认通道的行为）；上限为常量 `INCOMING_STREAM_QUEUE = 64`，不可运行时配置。
- 待接收队列满时不会阻塞等待；依赖流队列排空后恢复，不保证无限并发开流。
- `dial` 从发起 TCP 连接起对连接/握手/认证共享默认 10 秒截止时间（`ClientConfig::with_handshake_timeout` 可配）；`accept()` 等待来客 TCP 接入本身没有默认 10 秒超时，TCP 接入后才以 `ServerConfig::with_handshake_timeout` 的默认 10 秒预算执行 SSH 握手与认证；会话建立后单流读写没有内建超时或空闲超时。
- 私钥 PEM 由 `write_openssh` 直接写出，不提供口令加密格式；身份文件权限保护由 `nexcab-daemon` 负责。
- 当前没有连接重连、自动地址重解析或会话恢复；会话关闭后需调用方重新 `dial`。
- SSH 配置使用 russh 默认值（含默认加密/算法选择），未针对 FIPS/特定平台合规性验证。

## 相关文档

- [工作区总览](../../README.md)
- [传输库选型与通道时序决策](../../.agents/notes/decisions/2026-12-14-传输库选型与通道时序.md)
- [核心语言与节点传输决策](../../.agents/notes/decisions/2026-12-14-核心语言与节点传输.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- CAB-003 实施报告（本机工作记录，不随仓库发布）
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
