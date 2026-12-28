# nexcab-transport

阶段编号来自[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。

## 职责与边界

`nexcab-transport` 是 **节点间 SSH 传输原型**：主动端通过一条 TCP 连接与被动端建立 SSH 会话，双方以 Ed25519 节点密钥做 `publickey` 认证；认证完成后任一端都可以在会话内按需开通新的 SSH `session` 通道作为双向业务流，对端通过 `accept_stream` 取得对应流。

边界之外：

- 业务流内的 `service.invoke` 元数据、`hello` 握手、协议版本/能力协商与错误帧属于 CAB-004 `nexcab-protocol` 和 CAB-010 的 `nexcab-daemon::session` dispatcher；本 crate 只提供认证上下文（`AuthenticatedPeer`）与会话/流类型；
- CAB-009 在本 crate 的 `enrollment` 模块实现受限入网认证适配：初始入网使用 `keyboard-interactive` 绑定签名 token 与申请者公钥持有证明，过期恢复使用 `publickey` 仅接受已绑定申请者公钥，入网/恢复会话仅允许单条受限控制通道并禁止业务流。CAB-010 在同一监听上接入 Ready 角色：`EnrollmentServerConfig::with_ready_sessions(sender)` 配置后，通过 `ready_key_authorized` 的节点以 `READY_USER`（用户名 `nexcab`）公钥认证成功并打开控制/业务通道时，服务器以 `TransportSession`（含认证身份 `AuthenticatedPeer`）交给 daemon 会话 dispatcher；未配置 sink 时 Ready 认证被拒绝，入网/恢复隔离不变。远端撤销通知（`relation.revoke` 控制流消息）与在途宽限期由 CAB-015 在 daemon 层实现。
- 对端状态机、地址重解析、退避与重连属于 CAB-011；本 crate 不保存会话状态或自动重连；
- 网关 HTTP 转发、TCP 监听转发与目录同步分别属于 `nexcab-gateway`、CAB-016、CAB-012。

## 适用场景与调用方式

- 集成测试和节点会话层通过 `ServerConfig` + `TransportListener` 接受连接、通过 `ClientConfig` + `dial` 建立会话；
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
| `enrollment::EnrollmentAuthority` | `bind_async` 在当前请求内等待本地绑定结果。默认实现调用原有同步 `bind` 一次。接收端可以在不持有存储锁的情况下等待本地写入机会，原有校验顺序和协议保持不变 |
| `enrollment::EnrollmentServer` | `bind(addr, config)`（单地址，保留操作系统默认套接字语义，不强制 `IPV6_V6ONLY`，用于 legacy `[node] listen` 兼容）、`bind_addresses(&[SocketAddr], allow_family_fallback, config)`（新式计划：每个地址一个独立套接字，IPv6 套接字强制 `IPV6_V6ONLY`；端口 0 多地址共享首个分配的临时端口；`allow_family_fallback` 仅对不可用地址族的通配地址降级：按原生错误码识别（Unix `EAFNOSUPPORT`/`EPROTONOSUPPORT`/`EADDRNOTAVAIL`，Windows `WSAEAFNOSUPPORT`/`WSAEPROTONOSUPPORT`/`WSAEADDRNOTAVAIL`）或 `Unsupported`/`AddrNotAvailable` 错误类别，不吞掉其他原生/未命名类别错误；任意绑定失败关闭已绑套接字并报错）、`local_addr()`/`local_addrs()`、`serve_until(shutdown)`（多套接字并发 accept） |
| `ClientConfig` | `new(client_key, expected_server_key)`、`with_fingerprint(client_key, fingerprint) -> Result<Self, TransportError>`（OpenSSH `SHA256:` 指纹 pin，空/非 `SHA256:`/超 256 字节预检拒绝）、`with_handshake_timeout(Duration)`；pin 类型的 Debug 只输出指纹 |
| `dial(addr, config)` | 建立 TCP 连接、执行 SSH 握手、按公钥或指纹 pin 校验对端 host key、以节点密钥认证并返回 `TransportSession`；`AuthenticatedPeer` 身份始终由握手校验通过的实际 host key 导出，不取自调用方预期值；从发起 TCP 连接起共享同一绝对截止时间（默认 10 秒） |
| `AuthenticatedPeer` | SSH 认证成功后由对端公钥导出的不可伪造身份：`node_id()`（64 位小写 hex）、`public_key_openssh()`；`from_public_key(&PublicKey)` |
| `TransportSession` | `peer()`、`open_stream()`、`accept_stream()`、`try_accept_stream()`、`close_streams_opened_before_ready_control_bytes(control_bytes_read)`、`is_closed()`、`disconnect()`、`close()`；Drop 时关闭底层 TCP 连接 |
| `TransportStream::open_event_seq()` | 对端开流时记录的 SSH 包序事件序号（本端打开的流为 `None`），供分发器按线序区分握手期违规流与 Ready 后立即打开的业务流 |
| `TransportStream` | `AsyncRead + AsyncWrite`；关闭/释放只影响对应通道；`closed_watcher()` 返回 `ChannelCloseWatcher`，`is_closed_by_peer()` 查询对端通道状态；`send_completion_marker()` 发送同通道 TCP 完成标记（SSH client 侧用标准 `"signal"` 请求 + 保留名 `nexcab-tcp-complete`，SSH server 侧用标准 `"exit-status"` 请求 + 保留值 `0x4E435443`；仅在 EOF 之后、CLOSE 之前按会话 FIFO 发送，不写入原始字节流） |
| `ChannelCloseWatcher` / `ChannelPeerState` | 区分单向半关闭（对端 `CHANNEL_EOF` → `HalfClosed`，`closed()` 不触发）与完全关闭（对端 `CHANNEL_CLOSE` 或 SSH 会话结束 → `Closed`，`closed()` 立即完成）；`peer_eof_seen()` 记录完全关闭前是否收到过对端 `CHANNEL_EOF`；`peer_completion_confirmed()` 仅在对端 EOF 之后、完全关闭之前收到精确同通道完成标记时置真（通道未注册时的提前标记、EOFF 前标记、其他通道标记、已释放/关闭后标记一律忽略）；基于每会话 `ChannelPeerStates`、每通道 `ChannelEntry` 与 `channel_eof`/`channel_close`/`signal`/`exit_status` 回调/watcher 版本，不依赖空闲超时或轮询 |
| `TransportSession::tracked_channel_records()` | 诊断：当前保留的通道记录数（存活 `ChannelEntry` + 有界早到回调缓冲）；记录随流/watcher 生命周期回收，无存活通道时回到 0 |
| `TransportStream::is_closed_by_peer()` | 对端是否已完全关闭该通道（`ChannelPeerState::Closed`） |
| `TransportError` | `Io`、`Ssh`、`Key`、`UnsupportedKeyAlgorithm`、`AuthenticationRejected`、`PinMismatch`、`HandshakeFailed`、`HandshakeTimeout`、`SessionClosed`、`InvalidInput` |
| 常量 | `INCOMING_STREAM_QUEUE = 64`；`DEFAULT_HANDSHAKE_TIMEOUT = 10s`；认证用户名固定为 `nexcab`（内部常量） |

认证与连接语义：

- 认证只接受 `publickey` 方法；服务端只接受配置列表中精确匹配的公钥；客户端通过 `check_server_key` 校验固定公钥或 `SHA256:` 指纹 pin，不匹配返回 `PinMismatch` 且不建立会话；
- `dial` 从发起 TCP 连接起计时，TCP 连接、SSH 握手、host key 校验与认证共享同一绝对截止时间（默认 10 秒，可配置）；任一阶段超时返回 `HandshakeTimeout` 并关闭底层连接；
- `TransportListener::accept` 先等待来客 TCP 连接接入，该等待**本身没有默认 10 秒超时**（无连接时可一直等待）；TCP 接入之后才创建握手截止时间，对 SSH 握手与认证应用默认 10 秒（可通过 `ServerConfig::with_handshake_timeout` 配置）预算，接入后超时返回 `HandshakeTimeout` 并关闭底层连接；
- 每端待接收流队列容量为 64。队列满时被动端拒绝超额通道（对端收到 `CHANNEL_OPEN_FAILURE`），主动端立即关闭超额通道（对端读到 EOF），两种情况都不阻塞 SSH 事件循环，既有流可继续读写；队列排空后新通道恢复可用；
- 连接持有同步关闭句柄：拨号超时、接入后握手超时、调用方取消 `dial`/`accept` future、释放 `TransportSession` 都会关闭底层 TCP 连接，使对端在有界时间内观察到 EOF，不依赖 russh 后台任务自行退出。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出、公开类型重导出、`AUTH_USER`、`INCOMING_STREAM_QUEUE`、`TransportError` |
| [`src/keys.rs`](src/keys.rs) | `NodeKeypair`：Ed25519 生成/解析/导出、指纹与 node_id |
| [`src/client.rs`](src/client.rs) | `ClientConfig`、`ServerKeyPin`、`dial`、`ClientHandler`：主动拨号、阶段超时、公钥/指纹 host key pin 校验、认证身份取自实际校验的 host key、被动端开流回调 |
| [`src/server.rs`](src/server.rs) | `ServerConfig`、`TransportListener`、`ServerHandlerImpl`：监听、握手超时、授权公钥校验、认证完成信号、通道开流/拒绝 |
| [`src/session.rs`](src/session.rs) | `AuthenticatedPeer`、`TransportSession`、`TransportStream`、`SessionHandle`、`StreamOrder`、`ChannelPeerStates`/`ChannelCloseWatcher`/`ChannelPeerState`：认证身份、双向按需开流、接收队列、包序违规流清理、对端通道半关闭/完全关闭跟踪、关闭与会话状态 |
| [`src/connection.rs`](src/connection.rs) | TCP 连接关闭句柄 `ConnectionCloser`，保证取消/超时/释放时有界关闭连接 |
| [`tests/ssh_transport.rs`](tests/ssh_transport.rs) | Tokio 集成测试：双端并发流、单流关闭隔离、通道时序、大负载、未授权密钥、未固定 host key、握手超时、版本交换后拨号超时、取消拨号/接受、释放会话对端 EOF、重复失败拨号不积累描述符（Linux）、双向满队列隔离与恢复、半关闭不触发完全关闭 watcher 且反向仍可传输（`channel_close_watcher_distinguishes_half_close_from_full_close`）、连续开关/队列拒绝/主被动异常断线后通道记录回到基线（`channel_records_reclaim_across_switches_rejections_and_abrupt_disconnects`）、关闭回调与最后引用释放并发竞态后记录归零且同会话可继续开流（`channel_callbacks_race_with_last_reference_release_and_session_stays_usable`） |
| [`tests/enrollment_isolation.rs`](tests/enrollment_isolation.rs) | 入网/恢复通道隔离、恢复限流与 Ready 角色移交隔离（`ready_role_handoff_is_isolated_from_enrollment_and_recovery`） |
| [`Cargo.toml`](Cargo.toml) | 依赖 `russh 0.66.2`、`nexcab-protocol`、`sha2 0.11.3`、`socket2 =0.6.7`（监听套接字选项，独立双栈 `IPV6_V6ONLY`）、`tokio 1.54`（`io-util`/`net`/`rt`/`sync`/`time`）；Unix `libc 0.2`（原生地址族错误码识别）；开发依赖 tokio 额外特性 |

## 上下游依赖关系

- **依赖**：`russh 0.66.2`（SSH 协议、密钥与通道实现）、`nexcab-protocol`（入网控制消息）、`sha2 0.11.3`（nonce 哈希）、`socket2 =0.6.7`（监听套接字绑定与 `IPV6_V6ONLY`）、`tokio 1.54`（异步 I/O、时间、通道）与 Unix `libc 0.2`（原生地址族错误码）。
- **上游调用方**：`nexcab-daemon` 直接依赖本 crate 的 `NodeKeypair` 做身份密钥编解码（`crates/daemon/src/runtime/identity.rs` 通过 `NodeKeypair::generate`/`write_openssh`/`from_openssh`/`node_id` 管理本机身份）；`crates/daemon/src/node.rs` 为监听配置 Ready 会话 sink 并在 `crates/daemon/src/node/session.rs` 使用本 crate 的 `AuthenticatedPeer`、`TransportSession`/`TransportStream` 执行 hello 握手、heartbeat 收发与业务流分类；`crates/daemon/src/peer.rs` 使用 `ClientConfig`/`dial`（含指纹 pin）发起主动拨号。
- **不依赖**：本 crate 不依赖 `nexcab-core`、`nexcab-platform`、`nexcab-gateway`；协议编解码在 `nexcab-protocol`，连接状态机/重连属于 `nexcab-daemon::peer`。

## 已实现功能

- 单条 TCP 连接上的 SSH 会话建立、Ed25519 `publickey` 双向认证与固定 host key 校验（支持完整公钥或 OpenSSH `SHA256:` 指纹 pin，认证身份始终由实际校验的 host key 导出）。
- 仅授权公钥列表可认证；用户名为固定的 `nexcab`。
- 会话内任一端按需开通 `session` 通道作为业务流；`TransportStream` 读写与关闭隔离。
- `AuthenticatedPeer` 认证身份与 `TransportSession::peer()`；`try_accept_stream()`/`close_streams_opened_before_ready_control_bytes()` 供 dispatcher 按 SSH 包序关闭对端 `session.ready` 之前打开的违规流（不误关 Ready 后立即打开的流）；`disconnect()` 供 dispatcher 关闭协议错误会话。
- `ChannelCloseWatcher`（`TransportStream::closed_watcher()`）区分对端单向半关闭（`CHANNEL_EOF`，watcher 不触发、反向仍可传输）与完全关闭（`CHANNEL_CLOSE` 或 SSH 会话结束，watcher 立即完成）；供节点协议 1.0 TCP 转发在完全关闭时打断空闲读/阻塞写且不靠空闲超时。
- **有界最小桥接**：`TransportStream` 读侧由每流一个任务消费 `ChannelMsg`（Data→容量 1 的入站队列，任务在队满时最多再持 1 个包；单包 ≤32 KiB 最大包长，故桥接读缓冲 ≤64 KiB/方向；Eof/Close→EOF；`Signal`/`ExitStatus`/窗口调整等控制消息不进入原始字节流），写侧不设常驻队列：每次 `poll_write` 以 ≤32 KiB 分块持有单个待写 future，`poll_shutdown` 先清空待写块再完成 EOF 发送，Drop 中止读任务并对该通道发送 `CHANNEL_CLOSE`；完成标记经 `ChannelWriteHalf::signal`/`exit_status` 在同一会话发送队列中排在已发送 EOF 之后。
- **通道记录按生命周期回收**：每通道状态存于 `ChannelEntry`（由 `ChannelPeerStates` 用 `Weak` 登记），`TransportStream` 与每个 watcher 持有强引用；最后一个引用释放时 `ChannelEntry::drop` 立即从登记表移除并记入有界已释放 ID 环（128），使流/监听关闭后记录数回到基线。晚到回调（对应已释放 ID）被忽略而不重建记录；早到回调（流对象注册前到达）进入有界待消费缓冲（32），注册时消费。
- **锁外通知与释放**：`record_id`（EOF/CLOSE 回调）只在登记表锁内取出/升级通道条目或更新待消费缓冲，watcher 通知（`entry.upgrade`）与局部强引用释放都在释放登记表锁之后进行；最后引用析构触发的 `release` 重入登记表锁时锁已空闲，关闭回调不再自锁。`close_all` 同样在锁外通知与释放。
- **断线终态不可逆**：`close_all()` 设定会话终态并清空待消费缓冲与已释放 ID 环；此后 `record_*` 不再缓冲任何事件，任何迟注册的流直接以 `Closed` 起始，其 watcher 立即完成（注册与断线并发两种顺序结果一致）。`ClientHandler`/`ServerHandlerImpl`（client/server/enrollment）在 `Drop` 时调用 `close_all()`，因此主动端与被动端在正常或异常断线时都能让 watcher 完成并回收记录。
- 连接级 `StreamOrder`：handler 的 `channel_open_session` 与 `data` 回调按 SSH 包序记录事件序号及控制流累计字节；会话首选本地或对端打开的通道视为控制流；分发器读取对端 `session.ready` 帧后以对应控制数据事件为界。
- Ready 角色监听移交：`EnrollmentServerConfig::with_ready_sessions` 将认证成功的 Ready 会话（含认证身份与通道队列）交给 daemon；入网/恢复路径不产生 Ready 会话。
- 单会话多维并发流、超过初始窗口的大负载传输。
- **已知限制（R7 背压探针，待方案裁定）**：同会话/同 TCP 连接内，通道控制消息（EOF/CLOSE/完成标记）与数据按 SSH 包序排队，接收端未消费数据超过通道缓冲时控制包会被队头阻塞；`ChannelCloseOnDrop`/本地 `CHANNEL_CLOSE` 会立刻从 russh 通道表移除该通道，对端随后到达的 `CHANNEL_WINDOW_ADJUST` 会触发 russh `WrongChannel` 并使整个 SSH 会话退出（重连后资源才归零）。4/8 MB 未读入口中止探针已复现该会话下线（`ClientHandler disconnected reason=Error(Ssh(WrongChannel))`）；详见 `r7-backpressure-session-drop.log` 与 R7 检查点报告。
- 主动拨号自 TCP 连接起、被动端自 TCP 接入后起的握手/认证共享截止时间超时处理；超时/取消/释放时有界关闭底层连接并用同步关闭句柄使对端观察到 EOF。
- 有界待接收流队列（64）与满队列行为：被动端拒绝超额通道，主动端立即关闭超额通道，不阻塞事件循环，排空后恢复。
- `NodeKeypair` 生成、OpenSSH PEM 导出/导入、只接受 Ed25519、`node_id`/指纹派生、`Debug` 不泄露私钥。

## 部分实现 / 原型 / 未实现项

- 本 crate 是 **SSH 传输层**，不是完整节点协议栈：不包含 `hello`/`session.ready` 握手、协议版本/能力协商与心跳分发（CAB-010 的 `nexcab-daemon::session`）、业务流内 `service.invoke` 准入（CAB-014）或对端状态机/重连（CAB-011 的 `nexcab-daemon::peer`）；这些由 `nexcab-protocol` 与 `nexcab-daemon` 组合。
- 节点关系持久化/管理面在 `nexcab-daemon` 与 `nexcab-protocol`；本 crate 负责受限 SSH 认证与入网控制通道、token/proof 原语及恢复失败统一拒绝/按公钥限流（`DEFAULT_RECOVERY_MAX_FAILURES=5`、`DEFAULT_RECOVERY_FAILURE_WINDOW=60s`，可经 `EnrollmentServerConfig::with_recovery_rate_limit` 测试配置）。远端撤销通知/宽限期（CAB-015）在 daemon 层实现，本 crate 仅提供控制通道传输；Ready 角色已由 CAB-010 移交 daemon 会话 dispatcher，业务准入与应答由 `nexcab-daemon::invoke` 通过 dispatcher 的业务流事件实现（CAB-014）。
- 未实现端口转发或其他通道类型，业务流直接使用 SSH `session` 通道；这与设计决策“按需开流”一致，但不是通用 SSH 转发实现。
- 未实现会话级密钥轮换、host key 变更处理或加密存储节点私钥（由 daemon 身份文件权限保护）。

构建前先运行 `python3 scripts/prepare-russh.py`；补丁评估见[依赖与工具链选型](../../docs/development/2026-12-19-依赖与工具链选型.md)。

## 测试

`cargo test --locked -p nexcab-transport`

## 已知限制

- 用户名固定为 `nexcab`，不支持配置化 SSH 用户名或其他认证方法。
- 仅支持 Ed25519 节点密钥；其他算法导入返回 `UnsupportedKeyAlgorithm`。
- 被动端对超额通道拒绝（`CHANNEL_OPEN_FAILURE`），主动端对超额通道先确认后立即关闭（依赖 russh 在回调前确认通道的行为）；上限为常量 `INCOMING_STREAM_QUEUE = 64`，不可运行时配置。
- 待接收队列满时不会阻塞等待；依赖流队列排空后恢复，不保证无限并发开流。
- `dial` 从发起 TCP 连接起对连接/握手/认证共享默认 10 秒截止时间（`ClientConfig::with_handshake_timeout` 可配）；`accept()` 等待来客 TCP 接入本身没有默认 10 秒超时，TCP 接入后才以 `ServerConfig::with_handshake_timeout` 的默认 10 秒预算执行 SSH 握手与认证；会话建立后单流读写没有内建超时或空闲超时。
- 私钥 PEM 由 `write_openssh` 直接写出，不提供口令加密格式；身份文件权限保护由 `nexcab-daemon` 负责。
- 本 crate 不提供连接重连、地址重解析或会话恢复；会话关闭后需调用方重新 `dial`（daemon 的 CAB-011 `peer` 模块负责重连与退避）。
- SSH 配置使用 russh 默认值（含默认加密/算法选择），未针对 FIPS/特定平台合规性验证。

## 相关文档

- [快速开始](../../README.md)
- [传输库选型与通道时序决策](../../.agents/notes/decisions/2026-12-14-传输库选型与通道时序.md)
- [核心语言与节点传输决策](../../.agents/notes/decisions/2026-12-14-核心语言与节点传输.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)

准备 russh 必须在 Cargo 构建或测试开始前完成，不可与 Cargo 并行执行。
