# nexcab

NexCab 工作区构建、本机管理 IPC（CAB-002）、SSH 传输原型（CAB-003）、节点协议基线（CAB-004）、初始化流程（CAB-005）、管理接口（CAB-006）、服务注册（CAB-007）与本机 HTTP 网关（CAB-008）入口。工作区使用 Rust 2024 edition、resolver 3，统一版本 0.1.0。第三方依赖按任务验证后锁定于 `Cargo.lock`：`nexcab-platform` 的 Windows 目标使用 `windows-sys 0.61.2`（传递依赖 `windows-link 0.2.1`）；`nexcab-transport` 使用 `russh 0.52.1` 与 `tokio 1.54.2`（传递依赖含 `windows-sys 0.59.0`，由 `home 0.5.11` 在 Windows 目标使用）；`nexcab-protocol` 使用 `rmp 0.8.15`、`rmp-serde 1.3.1` 与 `serde 1.0.230`（`serde_derive`）；`nexcab-daemon` 使用 `nexcab-transport`（内部路径依赖，复用节点密钥编解码）与 `rusqlite 0.37.0`（`bundled` 特性，传递 `libsqlite3-sys 0.35.0`），仅在测试使用 `tempfile 3.27.0`（`nexcab-platform` 测试亦使用同一锁定版本）；CAB-006 仅新增工作区内依赖边（`nexcab-cli` → `nexcab-client`/`nexcab-platform`/`nexcab-protocol`，测试使用 `nexcab-daemon` 与 `tempfile`）与 Unix 目标的 `libc 0.2.191` 直接依赖（`nexcab-platform`、`nexcab-daemon`，原本已是传递依赖）；CAB-007 新增工作区内依赖边 `nexcab-daemon` → `nexcab-core` 与 `toml_edit 0.22.27`（`default-features = false`，`parse`/`display`；传递 `winnow 0.7.15`、`indexmap 2.14.2`、`toml_datetime 0.6.11`、`toml_write 0.1.2`、`equivalent 1.0.3`、`hashbrown 0.17.1`）。CAB-008 不新增外部依赖版本，只新增工作区内依赖边 `nexcab-gateway` → `nexcab-core` 与 `nexcab-daemon` → `nexcab-gateway`，`nexcab-gateway` 直接依赖已锁定的 `tokio 1.54.2`（`io-util`/`macros`/`net`/`rt`/`sync`/`time`，测试另用 `rt-multi-thread`），`nexcab-daemon` 直接启用同一锁定 `tokio 1.54.2`（`rt`/`net`/`sync`/`time`）承载守护进程网关线程，测试使用 `tempfile 3.27.0`。`Cargo.lock` 仍锁定 212 个包（CAB-006 为 205）。

## 工作区

八个包统一位于 `crates/`：

- `cli`：可执行目标 `nexcab`
- `daemon`：可执行目标 `nexcabd`
- `core`
- `protocol`
- `transport`
- `gateway`
- `client`
- `platform`

包名统一为 `nexcab-<目录名>`。库引用保留 `nexcab_` 前缀。

## 本地验证

前置条件：安装 Rust stable（最低 Rust 1.85，包含 rustfmt 和 clippy），在 Linux 或 Windows 原生终端进入仓库根目录。Windows MSVC 工具链需要 Visual Studio C++ Build Tools。

在干净工作区执行：

```sh
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
```

可用 `CARGO_TARGET_DIR` 指向新的空目录以确认无旧构建产物。

Windows 交叉编译与链接（Linux 宿主机可使用带 `x86_64-w64-mingw32-gcc` 的容器）：

```sh
cargo build --workspace --locked --target x86_64-pc-windows-gnu
cargo test --workspace --locked --no-run --target x86_64-pc-windows-gnu
```

## 节点协议基线（CAB-004）

`nexcab-protocol` 定义节点间 MessagePack 帧、消息与版本兼容基线（协议 1.0），`nexcab-daemon` 提供最小 SQLite 目录快照持久化样例。规范见[节点协议帧规范](docs/protocols/2026-12-14-NexCab节点协议帧规范.md)、[协议版本兼容表](docs/protocols/2026-12-14-协议版本兼容表.md)与[消息样本](docs/protocols/samples/README.md)。

| 类型 | 说明 |
|---|---|
| `node_frame` | 4 字节大端长度 + MessagePack 负载，负载 1..=1 MiB（`MAX_NODE_FRAME_BYTES = 1048576`）；`NodeFrameDecoder` 支持分段与连续帧，`read_frame` / `write_frame` 用于阻塞流；超限头部在分配负载前拒绝，错误后解码器毒化 |
| `node_message` | `hello`、`directory.sync`、`directory.update`、`service.invoke`、`health.report`、`unlink.notify`；`{"type": ..., "body": ...}` 命名映射编码，先解析原始 MessagePack 校验信封及各层结构必须是实际映射（拒绝位置数组）并在转换前拒绝已知结构映射重复键（`DuplicateKey`），保留未知可选字段忽略兼容；区分 `endpoint` 缺键与显式 `nil`（`tcp_port` 出现该键即拒绝）；`hello` 地址按可达 IPv4/带方括号 IPv6 `IP:port` 校验；未知类型/缺失字段/尾随字节/非法字段值拒绝；目录不携带 `upstream` |
| `version` | `ProtocolVersion`（`PROTOCOL_VERSION = 1.0`）Major 不同拒绝、同 Major 取较小 Minor；`negotiate_capabilities` 逐项选最高共同显式版本，无共同版本禁用，能力不授予权限 |
| `directory_store` | 基线表 `directory_snapshots(node_id, node_name, version, snapshot)`，事务替换每个来源的完整快照，重启后加载一致；版本化迁移与关闭流程由 CAB-005 提供 |

样本位于 `docs/protocols/samples/`（可解码帧 11 个，其中 `hello_v2_0` 用于兼容拒绝、2 个证明未知可选字段兼容）；帧拒绝 3 个；消息/形状/字段/地址/重复键拒绝 24 个），以完整帧十六进制保存，测试加载样本并校验解码、重编码一致与拒绝错误。`directory_update.frame.hex` 另作为 SQLite 重启往返样本：写入临时数据库、释放连接、重新打开并比较完整 `DirectoryUpdate`，同时覆盖替换、空快照清空来源、多来源隔离、损坏负载、非规范负载读取拒绝与元数据不匹配拒绝。

测试位于 `crates/protocol/tests/node_protocol.rs`（18 项）、`crates/protocol/tests/raw_allocation.rs`（1 项分配回归）与 `crates/daemon/tests/directory_store.rs`（7 项），另有 `nexcab-protocol` 单元测试 15 项（含既有管理帧 8 项）。运行：

```sh
cargo test -p nexcab-protocol --locked
cargo test -p nexcab-daemon --locked
```

范围边界：本任务不实现 `hello` 会话流程与不兼容关闭动作（CAB-010）、`service.invoke` 转发语义（CAB-014）、健康过期处理（CAB-013）、撤销宽限期（CAB-015）与 SQLite 迁移/关闭流程（CAB-005）。通道打开成功不代表业务已接收：被动端队列满返回 `CHANNEL_OPEN_FAILURE`，主动端队列满时超额通道先确认后立即关闭；帧层遇到写入错误或截断按失败处理，不重试。Linux 实际执行通过；Windows 目标（`x86_64-pc-windows-gnu`）编译链接通过（含 `node_protocol` 与 `directory_store` 测试可执行文件），Windows 真机运行、GitHub CI 实际执行与最低 Rust 1.85 仍未验证。

## SSH 传输原型（CAB-003）

`nexcab-transport` 提供节点间 SSH 会话与按需业务流原型：主动端 `dial()` 以一条 TCP 连接建立 SSH 会话，双方以 Ed25519 节点密钥做 SSH `publickey` 认证；认证完成后任一端都可调用 `open_stream()` 在会话内开通新的 `session` 通道作为业务流，对端通过 `accept_stream()` 取得对应流。服务端直接开流经实测可行，无需控制通道协调对端开流。库选型与通道时序记录见[决策记录](.agents/notes/decisions/2026-12-14-传输库选型与通道时序.md)。

| 类型 | 说明 |
|---|---|
| `NodeKeypair` | 生成 Ed25519 节点密钥，提供公钥、SHA-256 指纹与私钥引用 |
| `ServerConfig` / `TransportListener` | 被动端配置（host key、授权对端公钥列表、握手超时默认 10 秒）与监听器；`accept()` 返回已认证的 `TransportSession` |
| `ClientConfig` / `dial` | 主动端配置（节点密钥、固定的对端 host key、握手超时）与拨号入口 |
| `TransportSession` | `open_stream()`、`accept_stream()`、`is_closed()`、`close()`；单会话可并发承载多条流 |
| `TransportStream` | 实现 `AsyncRead + AsyncWrite`；EOF/关闭只影响对应通道 |

认证只接受 `publickey` 方法（固定用户名 `nexcab`），服务端只接受配置的授权公钥列表，客户端通过 `check_server_key` 校验固定的对端 host key；握手与认证共享一个截止时间，超时返回 `HandshakeTimeout`。业务流使用按需开通的 `session` 通道，不依赖端口转发；通道内 `service.invoke` 等元数据与 `hello` 协商属于 CAB-004/CAB-010。

连接与队列边界：

- `dial()`、`accept()` 以及 `TransportSession` 持有底层 TCP 连接的关闭句柄。握手超时、调用方取消（丢弃 future）或释放会话对象都会关闭底层连接，使对端在有界时间内观察到 TCP EOF，不依赖 russh 后台任务自行退出。
- 待接收流队列固定为 `INCOMING_STREAM_QUEUE`（64 条）。队列满时回调不再等待：被动端拒绝超额通道（对端 `open_stream()` 收到 `CHANNEL_OPEN_FAILURE`，`AdministrativelyProhibited`）；主动端因 russh 在回调前已确认服务端发起的通道，只能立即关闭超额通道（对端读到 EOF）。两种情况都不阻塞会话事件循环，既有流可继续读写和关闭；队列排空后新通道恢复可用。

集成测试位于 `crates/transport/tests/ssh_transport.rs`，共 13 项：单连接双向并发流、单流关闭后其余流与新建流仍可用、通道时序、超过初始窗口的大负载传输、未授权客户端密钥拒绝、未固定 host key 拒绝、握手超时与对端观察 EOF、版本交换后拨号超时释放连接、调用方取消拨号释放连接、调用方取消接受释放连接、释放会话使对端观察到关闭、重复失败拨号不积累描述符（Linux）、双向满队列隔离超额通道且既有流可用并恢复。运行：

```sh
cargo test -p nexcab-transport --locked
```

Linux 实际执行 13/13 通过；Windows 目标（`x86_64-pc-windows-gnu`）编译链接通过，Windows 真机运行未验证。

## 本机管理 IPC（CAB-002）

管理面仅本机可达：Linux 使用 Unix domain socket，Windows 使用命名管道；不创建任何 TCP/UDP 网络监听。`nexcabd` 常驻入口与 CLI 管理命令留给 CAB-006，本任务交付平台 IPC 层（`nexcab-platform`）、帧与最小消息（`nexcab-protocol`）、管理客户端（`nexcab-client`）和最小管理服务端（`nexcab-daemon::admin`）。

### 端点与权限

| 平台 | 默认端点 | 权限与安全约束 |
|---|---|---|
| Linux | `$XDG_RUNTIME_DIR/nexcab/admin.sock`（未设置时返回 `MissingRuntimeDir`，不回退到 `/tmp`） | 父目录不存在时以 `0700` 创建；已存在的父目录若 group/other 可写则拒绝（`InsecureDirectory`）；socket 文件 `0600`；绑定前不覆盖任何非 socket 文件 |
| Windows | `\\.\pipe\nexcab-admin-<USERNAME>` | 使用 `PIPE_REJECT_REMOTE_CLIENTS` 拒绝远程客户端；首个实例使用 `FILE_FLAG_FIRST_PIPE_INSTANCE`，同名管道已存在时返回 `EndpointInUse`；CAB-002 原沿用进程默认安全描述符，CAB-006 已改为显式按当前用户 SID 的受保护 DACL（见下节），真机 ACL 效果待验证 |

### 端点清理与重启

- Linux：绑定前检查端点。活跃 socket（连接成功）返回 `EndpointInUse`；残留 socket（连接返回 `ConnectionRefused`）删除后重建；路径被非 socket 文件占用返回 `EndpointOccupied` 且不删除文件。监听器 Drop 时按绑定时记录的 `(dev, ino)` 匹配后删除 socket 文件，正常关闭后端点自动清理。
- Windows：命名管道对象在最后一个句柄关闭后由内核销毁，不留端点文件；重启后重新 `bind` 即可。
- 重启语义：监听器正常 Drop 或模拟崩溃遗留 socket 后，同一端点重新绑定即可继续服务。当前服务端每次 `serve_one` 处理一个连接，并发 accept 留给后续任务。

### 帧与错误语义

- 帧格式：4 字节大端负载长度 + 负载，单帧负载上限 64 KiB（`MAX_ADMIN_FRAME_BYTES`）。超限长度在分配负载前拒绝（`FrameTooLarge`）；帧边界前的干净 EOF 返回 `Ok(None)`，头部或负载中途断开返回 `Truncated`。CAB-002 只定义最小 `ping` / `pong` 消息，完整管理协议由 CAB-006 定义。
- 客户端错误（`AdminError`）：`Ipc`（未启动为 `IpcError::NotRunning`；Windows 实例均忙且等待超时为 `IpcError::Busy`）、`Frame`、`ConnectionClosed`（未收到响应服务端关闭）、`Decode`（未知消息）、`UnexpectedMessage`。
- 服务端错误（`ServeError`）：`Ipc`、`Frame`、`Decode`、`UnexpectedMessage`。干净断连在帧边界返回 `Ok(已响应请求数)`；截断帧、超限帧或未知消息只关闭当前连接并返回对应错误，监听器保持可用。

CAB-002 交付时两个可执行入口只输出版本并退出、服务端消息仅为最小 `ping`/`pong`；CAB-006 已接入完整管理协议、常驻 `nexcabd` 与 `nexcab status`（见『管理协议与状态命令（CAB-006）』）。CAB-004 交付时工作区测试 73 个（CAB-005 契约实现后为 129 个，CAB-006 初版后为 163 个；163 为初版历史统计口径，最终为 R03 返工后 177 项，见『管理协议与状态命令（CAB-006）』）：协议库单元 15 个（含既有管理帧/消息 8 个与节点协议 7 个）、节点协议集成 18 个、嵌套分配回归 1 个、平台端点 3 个、Linux IPC 集成 15 个、跨平台往返 1 个、SQLite 目录快照 7 个、SSH 传输原型 13 个（Linux 实际执行，Windows 目标编译链接，真机运行待补）。Windows 命名管道运行、Windows 传输运行、Windows SQLite 运行、GitHub CI 实际执行与最低 Rust 1.85 未验证。双平台验收进度见任务看板（本机工作记录，不随仓库发布）。

## 初始化与本机身份（CAB-005）

`nexcab-platform` 新增路径与布局模块，`nexcab-daemon` 提供身份、日志、SQLite 迁移与生命周期；`nexcab-transport` 的 `NodeKeypair` 增加 OpenSSH 编解码、Ed25519 限制与 `node_id`。

| 模块 | 说明 |
|---|---|
| `platform::paths` | `HomeLayout::resolve` 按 `--home` → `NEXCAB_HOME` → 平台默认（Unix `$HOME/.nexcab`，Windows `%USERPROFILE%\.nexcab`）解析；布局为 `config.toml`、`identity/`、`services/`、`data/`、`logs/`、`cache/`；新建目录 Unix `0700`，拒绝符号链接与非目录，沿用 CAB-002 的 group/other 可写校验，`identity/` 要求 group/other 无任何权限位；Windows 新建受管目录以显式受保护可继承仅属主 DACL 创建，既有对象按句柄区分普通目录和身份权限，详见 [platform](crates/platform/README.md)，不可信或无法判定即拒绝，不递归改动父目录 |
| `daemon::identity` | `identity/node_key` 保存 OpenSSH Ed25519 私钥；`node_id` 为公钥 SHA-256 指纹小写 hex（64 字符）；首次创建用同目录临时文件 + `sync_all` + Unix `hard_link` 或 Windows 同句柄无覆盖重命名，重复初始化复用已有身份，并发初始化收敛到首次写入；损坏、非 Ed25519、权限过宽（Unix `0600`/Windows DACL 含非可信受托人）或符号链接/非普通文件均拒绝且不替换；`Debug` 与错误不输出私钥 |
| `daemon::logging` | 追加写 `logs/nexcabd.log`（Unix `0600`），单行 `<unix-seconds> <LEVEL> <message>`；PEM 块替换为 `[redacted]`，换行折叠为空格；运行日志只记录 `node_id`、路径与 schema 版本 |
| `daemon::storage` | NexCab 专用库契约（R03 后重评方案）：`open_database` 事务外开启并回读 `PRAGMA foreign_keys=1`，`migrate` 校验连接前提（外键开启、无活动事务/附加库/临时对象）；`BEGIN IMMEDIATE` 内读版本、按需执行迁移、在提交版本前运行版本契约（v1 见下）并在已标版本库复验且不补建；`StorageError` 区分 `ConnectionConfig`/`IncompatibleSchema`/`Sqlite`。v1 契约仅接纳三类模板（标准 `node_id TEXT PRIMARY KEY NOT NULL`、`node_id TEXT NOT NULL UNIQUE`、末尾 `UNIQUE(node_id)`，后两者可带 `CONSTRAINT <name>`，支持 `abc$check` 与注释/引号边界），完整枚举 `main.sqlite_schema` 仅允许快照表、对应隐式自动索引与确认的 `sqlite_stat1/3/4`（拒绝其他表/视图/触发器/显式索引）；用 `table_xinfo`、`foreign_key_list`、`index_list/xinfo`（单列升序 BINARY `node_id`）交叉验证，并准备真实共享读写语句验证冲突目标；不兼容时保留原目录、数据与 `user_version`，不关闭约束、不自动修复/重写 |
| `daemon::directory_store` | `DirectoryStore::open` 先执行迁移；新增 `schema_version()` 与 `close()`，原快照读写与错误语义不变 |
| `daemon::runtime` | `DaemonRuntime::initialize(_in)` 串行执行：准备私有目录 → 确保 `config.toml`（缺失时创建英文注释占位，不覆盖已有文件）→ 打开日志 → 加载/创建身份 → 打开并迁移 SQLite；`shutdown()` 刷盘关闭日志与 SQLite 连接、可重复调用，关闭后拒绝 store 访问；`Drop` 兜底关闭。CAB-006 起提供 `status()` 快照与日志写入方法并接入常驻入口（见下节） |

验证（R03 后契约实现）：Linux `Linux 7.0.0-48-generic x86_64`、`rustc/cargo 1.100.0`、离线、`CARGO_HOME=target/cab004-cargo-home`、`TMPDIR=/tmp`（IPC 测试需短临时路径，`admin_ipc` 受 Unix socket `sun_path` 107 字节限制）、全新目录 `CARGO_TARGET_DIR=$PWD/target/verify-cab005-contract-linux`。`cargo fmt --all -- --check`、`cargo check --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、`cargo build --workspace --locked` 全部退出 0；**129/129** 通过（相对 R02 的 119 新增 10 项、移除 0：`storage_migrations` 18→26，新增 8 项契约/外键/对象/回滚测试；`nexcab-daemon` 库单元 0→2，模板匹配器单测；其余计数：平台单元 10、协议单元 15、节点协议 18、分配回归 1、传输单元 4、SSH 传输 13、`admin_ipc` 15、`admin_ipc_local` 1、`directory_store` 7、`identity` 9、`runtime_lifecycle` 7、`shutdown_resources` 1）。`nexcab`/`nexcabd` 输出版本不变。覆盖专用连接前提（外键开启回读、关闭连接拒绝但不切换、活动事务/附加库/临时对象拒绝）、三类模板与 `abc$check`/引号/注释边界及真实 CHECK/尾随子句拒绝、完整对象目录白名单（额外表/视图/持久触发器/显式索引拒绝）、结构反例（R01/R02 全部双版本）、外键五类反例（空父表/父行匹配/自引用/缺父表/反向引用）、v1 空库/负数/未来版本、迁移中途与建表后契约失败回滚、启动后测试连接触发器写失败回滚与同 store 重试、标准主键与纯 UNIQUE 双节点同版本写入更新重启、CAB-004 历史库双节点读写重启、失败启动 25 次 FD 与修复后身份读写恢复。

Windows 目标（`x86_64-pc-windows-gnu`，容器 `nexcab-win-cross:local`，离线，R03 后契约实现全新目录 `verify-cab005-contract-win`）：`cargo build --workspace --locked --target x86_64-pc-windows-gnu` 与 `cargo test --workspace --locked --no-run --target x86_64-pc-windows-gnu` 均退出 0 且无警告，含新增测试可执行文件链接产出（产物哈希与新增符号见实施报告）；Windows 真机运行、GitHub CI 实际执行与最低 Rust 1.85 仍未验证。范围边界：不实现管理协议/CLI/常驻（CAB-006）、TOML 参数解析（CAB-006/007）或服务注册；`config.toml` 仅为不覆盖的占位文件。

## 管理协议与状态命令（CAB-006）

`nexcab-protocol::admin` 定义本机管理协议基线 1.0，`nexcab-client` 实现客户端请求与错误分类，`nexcab-daemon` 常驻入口提供管理服务，`nexcab-cli` 提供 `nexcab status` 与退出码；协议规范见[本机管理协议](docs/api/2026-12-14-本机管理协议.md)。

| 模块 | 说明 |
|---|---|
| `protocol::admin` | 管理协议独立于节点协议与软件版本：`AdminProtocolVersion(1.0)`，major 必须相同、同 major 取较小 minor、major 0 非法；请求/响应信封携带 `protocol`，命名 MessagePack 编码（沿用 CAB-002 的 64 KiB 有界帧）；请求 `ping`/`status`，响应 `pong`/`status{software_version,node_id,schema_version}`/`error{code,message}`；错误码 `incompatible_version`、`unsupported_request`、`internal`；未知可选字段忽略，未知请求类型或损坏负载由服务端返回 `unsupported_request` 错误响应并保持监听器可用 |
| `client` | `AdminClient::ping`/`status`/`request`；`AdminError` 区分未启动（`Ipc(IpcError::NotRunning)`）、版本不兼容（`IncompatibleVersion`，来自响应信封 major 不符或 `incompatible_version` 错误码）、服务端错误（`ServerError`）、连接关闭/帧/解码/编码/未预期响应与其它 IPC 错误；端点权限拒绝为 `IpcError::AccessDenied` |
| `daemon::admin` | `AdminServer::bind(endpoint, DaemonStatus)` 接收守护进程状态快照；`serve_one`、Unix `accept_timeout` 与通用 `serve_connection`（可包装可中断流）；协议级错误转为错误响应，帧截断/超限只关闭当前连接 |
| `daemon` 入口 `nexcabd` | `--home <path>`/`--version`/`--help`；无参数初始化 CAB-005 运行时、绑定用户管理端点并循环服务连接，日志追加 `admin endpoint listening: <endpoint>`；Unix 上收到 SIGINT/SIGTERM 后监听器等待以 50 ms 间隔检查停止请求，已接受连接在每次底层读写尝试前检查停止请求（覆盖成功、部分完成与 `Interrupted`/`WouldBlock` 重试路径；空闲连接、未完成帧、连续成功往返、阻塞读写均中止；未要求停止时轮询超时只继续等待，不截断合法慢请求），在 200 ms 关闭预算内移除 socket、冲刷并关闭 SQLite 与日志，退出码 0；启动/监听失败退出码 1，用法错误 2；Windows 仅阻塞在管道接受，信号优雅停止未实现 |
| `cli` 入口 `nexcab` | `status` 输出 `daemon: running`、`software_version`、`node_id`、`schema_version`（重复查询逐字一致）；`--version` 输出 `nexcab 0.1.0`；退出码：0 成功、2 用法错误、3 未启动、4 协议版本不兼容、5 请求失败（含端点解析失败、权限拒绝、服务器错误、连接关闭、解码/帧错误、响应类型不符） |
| 管理面用户隔离 | Unix：socket `0600`、父目录 `0700` 且必须属当前有效用户且 group/other 不可写；客户端拒绝非当前用户拥有的 socket，Linux 上用 `SO_PEERCRED` 核对对端有效用户；socket 属主不符、连接权限拒绝与客户端端点元数据查询的 `PermissionDenied` 均映射为 `AccessDenied`。Windows：`CreateNamedPipeW` 传入显式受保护 DACL，仅授权当前进程令牌用户 SID（SDDL `D:P(A;;GA;;;<当前用户 SID>)`），`PIPE_REJECT_REMOTE_CLIENTS` 保持；`AccessDenied` 指客户端打开端点被拒（`CreateFileW` 的 `ERROR_ACCESS_DENIED`），首次绑定冲突归 `EndpointInUse`、忙等待超时归 `Busy` |

Linux 验证（`Linux 7.0.0-48-generic x86_64`、`rustc/cargo 1.100.0`、离线、`CARGO_HOME=target/cab004-cargo-home`、`TMPDIR=/tmp`、全新输出目录 `target/verify-cab006-r03-linux`，R03 返工后实现提交 `5548415`）：`cargo fmt --all -- --check`、`cargo check --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、`cargo build --workspace --locked` 全部退出 0、无 warning；**177/177** 通过（R03 在 172 基础上新增 5：`nexcab-daemon` 库单元 8→12（始终就绪流成功/部分写/重试路径取消）、`admin_daemon_e2e` 13→14（连续请求下 SIGTERM）；其余：`admin_ipc` 23、`nexcab-protocol` 单元 20、`status_cli` 11、`nexcab-cli` 单元 0、`admin_ipc_local` 1、`directory_store` 7、`identity` 9、`runtime_lifecycle` 7、`shutdown_resources` 1、`storage_migrations` 26、`nexcab-platform` 单元 10、节点协议 18、分配回归 1、传输单元 4、SSH 传输 13）。`nexcab --version`/`nexcabd --version` 分别输出 `nexcab 0.1.0`/`nexcabd 0.1.0`。真实 `nexcabd` 关闭实测（信号到回收进程）：连续请求 1.08 ms、空闲连接 status 后 1.13 ms、未完成帧 SIGINT 1.11 ms、阻塞写响应 1.10 ms，均低于 200 ms 关闭预算。短 `TMPDIR=/tmp` 仍为 Unix socket 107 字节路径上限所需。

Windows 目标（`x86_64-pc-windows-gnu`，容器 `nexcab-win-cross:local`，离线，全新目录 `verify-cab006-r03w`，实现提交 `5548415`）：`cargo build --workspace --locked --target x86_64-pc-windows-gnu` 与 `cargo test --workspace --locked --no-run --target x86_64-pc-windows-gnu` 均退出 0 且无警告；Windows 真机运行、命名管道 DACL 属主/非属主实测、GitHub CI 实际执行与最低 Rust 1.85 仍未验证。范围边界：不含 CAB-007 服务注册、TOML 配置解析、公网中继或传输重构。

独立评审与最终 QA（记录既有结论，不改写评审/QA 原文）：评审人未参与实现，独立评审 R01 BLOCKED（记录（本机工作记录，不随仓库发布）），R02/R03 FIX_REQUIRED（记录（本机工作记录，不随仓库发布）、记录（本机工作记录，不随仓库发布））后完成两轮返工，R04 PASS（记录（本机工作记录，不随仓库发布），评审记录提交 `96b716c8a1e2d27b0fed35b536b2601dce79067e`）；最终 QA PASS（记录（本机工作记录，不随仓库发布），QA 记录提交 `d7e24eae6798f51ea69658b697fb191f8fd152ef`，文档收口前 HEAD）。版本链：基准 `e479fea1505b892a80ffdaff9192bdc84f510a75` → 首轮实现 `d7b829c92150fe779ec2a5d74b6bf03c164446f6` → R02 返工 `2e09f7f544667a1b0ac1ec7d06615cbd921a33e8` → 最终实现 `55484156bf13b71d41cf41a4629b10873ddd1676`；实施证据见实施报告（本机工作记录，不随仓库发布）。项目负责人已核对 R04/QA 验收通过；平台最终状态以 CAB-006 为准，CAB-007 由依赖唤醒继续。限制完整保留：Windows 真机 ACL 仍为上线条件（交叉编译链接不构成 ACL 运行验证，属主/非属主拒绝待真机取证）、Windows 常驻信号驱动优雅停止未实现、GitHub CI 未实际执行、最低 Rust 1.85 未验证、短 `TMPDIR`/107 字节 socket 路径限制保留。

## 服务注册与路由快照（CAB-007）

`nexcab-core` 提供本地服务模型与不可变 `RouteSnapshot`；`nexcab-daemon::services` 提供严格 TOML 导入、串行提交、原子文件持久化、查询响应上限预校验、快照发布与有界变更提示队列；管理协议 1.1 新增 `service_*`/`reload` 请求，并在管理响应统一出口按真实协议编码保证 64 KiB 帧边界（错误诊断超限时保留错误码并回退固定短消息）；`nexcab` CLI 新增服务命令。协议与语义见[本机管理协议](docs/api/2026-12-14-本机管理协议.md)与[服务注册提交与通知语义](.agents/notes/decisions/2026-12-14-服务注册提交与通知语义.md)；核心设计书 §5.2 已同步为文件提交后发布快照并引用既有声明式服务决策。

| 模块 | 说明 |
|---|---|
| `core` | 服务组/条目校验、可见性、端点类型、可选健康检查、上游解析（HTTP 保留无路径与 `/` 区别；TCP 仅回环 host:port）、HTTP 精确/前缀重叠判定、全局条目 ID 唯一、group ID 跨平台规则（1..=250 字节 ASCII，最终 `<group_id>.toml` ≤255 字节；拒绝 Windows 保留设备名与大小写不敏感碰撞；无静默截断/改名）、确定性排序的不可变 `RouteSnapshot` 与 `match_http` |
| `daemon::services` | `services/<group_id>.toml` 为权威来源；未知/重复字段、无效组 ID/路径/上游/健康检查拒绝；提交锁串行化；顺序为校验候选完整快照（冲突/重复/大小写碰撞）→按真实协议编码校验完整候选状态的聚合 `service_list` 与每个 `service_show` 响应均 ≤64 KiB（超限 `response_too_large`，不写文件/不改版本/快照/不通知）→原子写/替换/删除 TOML（短临时名 `.nexcab-tmp-<pid>-<nanos>-<counter>.tmp`，`sync_all` + 同目录 rename/硬链接）→版本推进→发布不可变 `Arc<RouteSnapshot>`→有界通道（容量 32）`try_send` 变更提示；`enqueued` 仅表示入队，`queue_full`/`receiver_closed` 可观察但不回滚、不阻塞；`RouteChangeConsumer::sync_latest` 覆盖首次读取与溢出后恢复；`enable/disable`、`update`、`remove` 检测目标文件未加载外部变化并以 `reload_required` 拒绝（保留磁盘编辑与旧快照），`reload` 全量校验无部分应用；启动无效/冲突/超限配置失败且不改文件 |
| 管理协议 1.1 与响应出口 | 同 major 协商较小 minor；1.0 旧客户端仍可 `ping`/`status`，1.0 发送服务请求返回 `unsupported_request`；请求 `service_add`/`service_update`/`service_remove`/`service_enable`/`service_disable`/`service_list`/`service_show`/`reload`；响应 `service_changed`（`notification`: `enqueued`/`queue_full`/`receiver_closed`）、`service_list`、`service_show`；错误码 `invalid_service`、`service_exists`、`service_not_found`、`service_conflict`、`commit_failed`、`reload_required`、`response_too_large`。所有响应经统一出口先按真实编码测量完整信封，≤64 KiB 才写出；错误消息超限时保留协议版本与错误码，把消息整体替换为固定短 ASCII `message omitted: exceeds management frame limit` 并重新编码核验，不按字符截断、不损坏 UTF-8、不断连（同连接后续请求可用）；普通短错误原信息保留（含控制字符/多字节）；成功响应仍依赖提交前候选校验，不在提交后截断或拒绝成功视图 |
| `runtime`/`admin`/`cli` | 启动加载服务快照并记录 `services ready`；`AdminServer::bind_with_services` 分派服务请求；CAB-008 起 `RouteChangeConsumer` 交给 `RegistryRouteSource` 按消费契约供网关读取（CAB-007 历史记录中“runtime 持有但不自动排空”已由 CAB-008 接入替代）；`nexcab service add|update|remove|enable|disable|show|list` 与 `nexcab reload`，变更输出 `snapshot_version`/`notification`，查询按 ID 升序输出，退出码沿用 0/2/3/4/5 |
| SQLite 边界与持久性 | 本地服务不写 SQLite；本地文件提交失败与 SQLite 动态状态事务失败分开验收、互不混称；路由匹配与 `service_list`/`service_show` 只读内存快照不查询 SQLite；重启从 TOML 恢复服务与路由（版本从 0 重新计数，不作为跨节点目录同步版本）；文件安装是提交点，安装后进程在回复前退出可能已生效但未回复；临时清理与 Unix 目录 `sync_all` 尽力而为、错误忽略，Windows 无目录同步，不声称未验证的断电原子性 |

Linux 验证（`Linux 7.0.0-48-generic x86_64`、`rustc/cargo 1.100.0`、离线、`CARGO_HOME=target/cab004-cargo-home`、`TMPDIR=/tmp`、全新输出目录 `target/verify-cab007-r02-linux`，R02 修复提交 `a021e948e82b2828df6af22e217e2a0f71520eac`，日志 `target/cab007-r02-linux.log`）：`cargo fmt --all -- --check`、`cargo check --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、`cargo build --workspace --locked` 全部退出 0、无 warning；**249/249** 通过（相对 R01 242 新增 7：daemon 库单元 30→34、`admin_services` 4→5、`admin_daemon_e2e` 15→16、`service_cli` 3→4；其余计数不变）。`nexcab --version`/`nexcabd --version` 分别输出 `nexcab 0.1.0`/`nexcabd 0.1.0`。真实 `nexcabd`/`nexcab` 手工探针（`target/cab007-r02-manual-e2e.log`）验证 R02 两例：`bad.toml`（未闭合字符串含 40000 个 a）add → exit 5 `invalid_service: message omitted: exceeds management frame limit`；35000 个双引号 show 参数 → exit 5 `service_not_found: message omitted: exceeds management frame limit`；随后同 daemon `list` 返回 v1 原 `g1`、`status` 正常，仅 `g1.toml` 存在、`bad.toml` 未落盘、daemon SIGTERM 退出 0。R01 探针与回归保留于 `target/cab007-r01-manual-e2e.log`。

Windows 目标（`x86_64-pc-windows-gnu`，容器 `nexcab-win-cross:local` 提供 mingw 链接器并挂载宿主只读 rustup/cargo bin，离线，全新目录 `verify-cab007-r02-win`，R02 修复提交 `a021e94`，日志 `target/cab007-r02-win.log`）：`cargo build --workspace --locked --target x86_64-pc-windows-gnu` 与 `cargo test --workspace --locked --no-run --target x86_64-pc-windows-gnu` 均退出 0 且无 warning，八个包与 **24 个测试可执行文件**（日志 `Executable` 行，另有 2 个产品可执行文件）编译链接通过；`nexcab.exe` 16018018 B SHA-256 `952bb8ae7f9534a4da7542f4925d8d2bb260febe3fe84b9d672f27601f53b796`，`nexcabd.exe` 105010510 B SHA-256 `b875a55dff3314a472973eabb39a4ec4611bfdb681fd2c3aef4f128bc773b060`，均 PE32+ x86-64 21 sections。Windows 真机运行、命名管道 ACL 属主/非属主实测、GitHub CI 实际执行与最低 Rust 1.85 仍未验证；Windows 服务命令仅编译链接（Unix 用例在 Windows 为空测试）。

独立评审与最终 QA（记录既有结论，不改写评审/QA 原文）：实施与评审分开，评审人未参与实现并独立评审；R01 FIX_REQUIRED（记录（本机工作记录，不随仓库发布），评审记录提交 `dd291427329495baaf0cf6781712fcfae59693b3`）与 R02 FIX_REQUIRED（记录（本机工作记录，不随仓库发布），评审记录提交 `7d4f6bc21590022c0de34443de09a6f29df52cdd`）后完成两轮定向返工，R03 PASS（记录（本机工作记录，不随仓库发布），评审记录提交 `5473a4d99804290ea3db9c1f38abee6bbb4f2144`）；最终 QA PASS（记录（本机工作记录，不随仓库发布），QA 记录提交 `f6ecf4e77d47a08a22fc51d14d78b9e951f87c3a`，即项目负责人核对时的 main HEAD）。提交按角色区分、不以历史提交指代当前 HEAD：实现链为基准 `7f9bc085adc510cbc51b1ef6e37551b20d007ce1` → 首轮实现 `994162135924946524b2e2652be9dbfc3e0e72ff` → R01 返工 `bc7bd040bce1f1b990d6e9c106000f6423ca866d` → R02 定向返工即最终实现 `a021e948e82b2828df6af22e217e2a0f71520eac`；评审/QA 记录提交即上列 `dd29142`、`7d4f6bc`、`5473a4d`、`f6ecf4e`；实施报告与看板文档提交为 `cf74a56`、`1a29a43`、`4416af4` 及本次收口提交。实施证据见实施报告（本机工作记录，不随仓库发布）。项目负责人已核对 R03/QA 验收证据；平台最终状态以 CAB-007 为准，CAB-008 待依赖唤醒继续。限制完整保留：Linux 249/249 与 Windows 仅编译链接口径不变；Windows 真机运行、命名管道 ACL 属主/非属主实测、Windows 常驻信号、GitHub CI 实际执行、最低 Rust 1.85、短 `TMPDIR`/107 字节 socket 路径、未实测断电与目录同步（Windows 无目录同步）、外部编辑与文件安装竞态（内容比对与安装之间未锁外部编辑器）限制保留；快照版本为进程内序号、重启从 0 重新计数，不作为跨进程目录同步版本；通知仅为已发布快照的有界变更提示（`enqueued` 仅表示入队），尚无生产模块消费；超长错误诊断按协议舍弃细节，仅保留错误码与固定短消息；查询与错误响应容量受完整管理响应 64 KiB 帧边界限制。

## 本机 HTTP 网关（CAB-008）

`nexcab-gateway` 实现本机 HTTP/1.1 数据面：精确/前缀匹配、原始路径 URI 映射、`/api/directory` 保留控制路由、请求与响应双向流式转发、取消释放与错误恢复；`nexcabd` 按[监听契约](docs/architecture/2026-12-14-CAB-008-监听契约草案.md)在启动时绑定回环 HTTP 监听（默认 `127.0.0.1:8787`，可配数值回环/端口 0，`config.toml` `[gateway] listen`），启动握手后记录本次 PID 与实际 URL 日志发现端口；`nexcab-daemon::gateway::RegistryRouteSource` 把不可变路由快照与变更通知队列接入网关，`GatewayService` 以专用 tokio 线程承载监听与分阶段关闭。四项路径契约与失败行为见[HTTP 网关路径与映射契约](.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)，HTTP 数据面协议见[本机 HTTP 网关协议](docs/api/2026-12-14-本机HTTP网关协议.md)。

| 模块 | 说明 |
|---|---|
| `core::validate_http_path` | 统一路径语法（绝对路径、无空白/控制/`?`/`#`/反斜杠/点段，`%` 后必须两个 ASCII 十六进制数字）；endpoint、upstream 路径、健康检查路径与网关请求路径共用 |
| `gateway::mapping` | `/api` 公开前缀剥离、原始路径匹配（不解码、不规范化）；精确目标带路径完整替换、无路径透传；前缀目标逐字 `P + suffix`（缺尾斜杠不补 `/`）；查询原样保留；保留 `/api/directory` 范围与 `/api/node:`；本机目录 JSON 仅含启用条目、确定性排序且不含 upstream |
| `gateway::lifecycle` | `StopCoordinator`/`StopCause`：`OnceLock` 一次记录首因与首次观测 T0、原子失败位累积、线程退出标志、活动任务计数、可注入信号检查；共享绝对期限 `D=min(G+100ms,T0+120ms)`、任务收齐 `T0+120ms`、线程目标 `T0+160ms`、总释放 `T0+200ms`（`std::Instant`、严格大于、恰好到点不超限）；纯函数/并发/超限注入测试 |
| `gateway::server` | `GatewayServer`/`GatewayListener`/`SnapshotProvider`/`GatewayLimits`/`GatewayServeOutcome`：HTTP/1.1 与 HTTP/1.0；请求/响应分帧（`Content-Length`、chunked、Until-EOF、HEAD/204/304）、逐块刷新流式转发、全双工请求上传与响应并发（上游提前响应取消剩余上传）、双向慢端背压、keep-alive 顺序复用、客户端断开/静默上游取消回收、逐跳头过滤与 Host 重写、`Expect: 100-continue`、10 秒上游连接超时；资源预算默认并发 64 连接（监听与公开 `serve_connection` 共用同一许可/计数，超限立即关闭）、单连接读缓冲 16 KiB、请求头 32 KiB/行 8 KiB/头数 128、响应头 64 KiB、chunk 行 1 KiB/trailers 8 KiB、每方向复制缓冲 16 KiB；400/404/405/431/501/502/505 错误分类；请求/响应 CL/TE、重复/冲突长度、chunk/trailers 与提前 EOF 边界定向校验；错误后同连接关闭不解析剩余正文、trailers 逐字转发且 `Trailer` 头剥离、上传失败/提前响应竞争单响应头、上游中断后同实例恢复；`GatewayListener` 将 `JoinSet`/listener/连接停止 watch 置于展开边界外，停止优先于分派、accept 错误走同一收尾、按共享绝对期限排空/中止/安全收齐并跳过 panic 自然排空、输出相对 T0 时刻与活跃任务归零；旧 `serve_listener`/`serve_listener_with_policy` 兼容包装保留 |
| `daemon::gateway` / `daemon::config` | `RegistryRouteSource`：首次 `sync_latest`、`try_recv` 比较版本忽略旧版本并再次 `sync_latest` 恢复 `queue_full`、接收端关闭时直读 `current_snapshot()`，转发不查 SQLite；`config.rs` 解析 `[gateway] listen`（默认 `127.0.0.1:8787`，仅数值回环/端口 0，未知根键兼容、gateway 表未知键拒绝）；`GatewayService` 专用线程启动握手（实际 `local_addr`）、最外层 `ThreadExitGuard` 原子标记展开/退出、runtime 内受控 panic 捕获（任务集合在捕获外）、单次 join 返回结构化结果（移除独立 exit 队列/布尔唤醒） |
| `nexcabd` 接入 | 启动顺序为 runtime（含配置校验）→管理端点→网关线程握手绑定→检查停止后刷新 `gateway listening: http://<actual-addr> pid=<pid>`/`admin endpoint listening`；启动/绑定/日志/握手失败先发布失败再统一 Option 资源收尾，仅释放自有句柄/保留既有数据并退出 1；管理 accept（10 ms 轮询/EINTR）与 `ShutdownAwareStream` 读写/重试、启动等待、网关 accept 循环均观察同一 `StopCoordinator`（含信号/失败位/线程退出/`is_finished`），阻塞管理残帧可无新流量感知线程退出；单次 join 后核对任务归零并按 T0 写 `gateway shutdown budget:`/`gateway shutdown sequence:`（首因、失败集合、listener_closed/tasks_collected/runtime_dropped/join_returned 相对 T0），再释放管理端点写 `shutdown: admin endpoint released`、最后 `runtime.shutdown()` 写 `shutdown: closing storage and log`；仅正常信号/自然排空/无失败/预算内退出 0，否则 1 |
| 边界 | 不含 TLS、WebSocket、HTTP/2、健康状态拦截（CAB-013）、远程目录（CAB-012）、跨节点路由（CAB-014）与 TCP 转发（CAB-016）；补充覆盖共享 T0/绝对期限/并发首停/守卫展开/受控 panic 捕获/ready 丢失/模拟 accept 错误清理/阻塞残帧唤醒等单元注入，未实测项（真实进程残帧+线程 panic 集成注入、OS 真实 accept 错误、线程创建/runtime 构建失败、新版本绑定后日志刷新失败、真实墙钟延迟/超限注入、真实双顺序进程竞态、永久阻塞/panic=abort/双 panic）在报告中逐项列明；Windows 仍仅编译链接验收 |

Linux 验证（R04 整改实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`，`Linux 7.0.0-48-generic x86_64`、rustc/cargo 1.100.0、离线、`CARGO_HOME=target/cab004-cargo-home`、`TMPDIR=/tmp`、全新输出目录 `target/verify-cab008-r04-linux`，日志 `target/cab008-r04-linux.log` 首行 `START 16:21:48 HEAD 4404bd2a12baa01a30b1888852c592f755c7777a`、末行 `EXIT 0 DONE 16:22:54`、无 warning）：五项检查全部退出 0；**316/316** 通过（较 R03 311 新增 5：gateway 库 15→18（join 分类/最终收齐回归 3）、daemon 库 41→43（app 组合子进程测试 2））；`nexcab --version`/`nexcabd --version` 输出 `nexcab 0.1.0`/`nexcabd 0.1.0`。定向日志 `target/cab008-r04-real-linux.log`：`gateway_daemon_e2e` 9/9（keep-alive 8.74 ms、短在途 62.16 ms 退出 0；长流 115.06 ms、慢上传 115.09 ms 退出 1 带诊断；静默/64 路并发 ≤200 ms 通过）与同生产核心阻塞残帧+网关 panic 组合子进程测试通过。

Windows 目标（R04 实现 `4404bd2`，`x86_64-pc-windows-gnu`、容器 `nexcab-win-cross:local`、离线、全新 `verify-cab008-r04-win`，日志 `target/cab008-r04-win.log` 首行 `START 16:21:48 HEAD 4404bd2a12baa01a30b1888852c592f755c7777a`、末行 `EXIT 0 DONE 16:22:14`、无 warning）：`cargo build --workspace --locked --target x86_64-pc-windows-gnu` 与 `cargo test --workspace --locked --no-run --target x86_64-pc-windows-gnu` 均退出 0，27 个测试程序 +2 产品程序编译链接通过；`nexcab.exe` 16018018 B `4861bb6f7d86903ec40dc3265489ee88b10f8cc2a086bbac3fc21a46da90c92c`，`nexcabd.exe` 113244777 B `3afa94e31f06cddaabf8d883d477265757950c67da1c2e4e4b23e65e53f5070f`，均 PE32+ x86-64 21 sections；`http_gateway` 41,024,358 B `55a2a564a72ec681d2ac504cbb464bc06ca04a4f0ed6d8d90e2bea6d5090df8e`，`gateway_service` 122,333,004 B `e63ab1fd5ee04ef9f7871c0a0b386821f929d54d5183befce1ca148388d11243`，`gateway_daemon_e2e` 7,607,919 B `09e6e7bc7be40206f52953716c9a9098c0956775b0cba67d232d7a727c63bf7a`，`nexcab_gateway` 25,304,049 B `3482c3c3afbec8005e2c3ff0dffab937f398c0f6f2081ee0a1913314a28448e2`。Windows 真机运行未执行。

R03 方案实施（`cb40868`、文档 `c14174b`）后项目负责人 R04 独立评审 **FIX_REQUIRED**（R04（本机工作记录，不随仓库发布），`5a16c2b`）：异步 join_next 丢弃 JoinError、最终收齐超限在空集合路径漏判、缺阻塞残帧+线程 panic 同生产核心组合子进程证据。本轮（`4404bd2`）统一全部 join 结果分类（预期 abort 取消/意外取消/panic 分离失败位）、在最终收齐事件与主收尾按共享绝对 +120 ms 独立评估（生产 `assess_completion_times` 同时评估 +120/+160/+200）、将 `run_daemon` 核心移入 `nexcab_daemon::app` 并以 `cfg(test)` 子进程驱动真实核心完成组合注入（无生产开关）；未自签 PASS，未启动 QA、CAB-009、CAB-008-WIN/32，交回项目负责人独立复审并组织 QA。未实测注入与全部前序未验证项保留于实施报告 R04 整改记录（本机工作记录，不随仓库发布）；无发布/部署授权。

R01（BLOCKED `3b2d419`）→ R02（FIX_REQUIRED `5c01fa1`，监听契约定稿 `412f10f`、实现 `0c3fc80`）→ R03（FIX_REQUIRED `27777ee`）：评审人提出[停止与线程退出协调方案](docs/architecture/2026-12-14-CAB-008-停止与线程退出协调方案.md)（`0078748`），项目负责人独立核对设计 PASS（核对记录（本机工作记录，不随仓库发布），`3c13f35`）。本轮按该方案实施统一生命周期（`cb40868`）：进程级 `StopCoordinator`/唯一 T0 与首因/失败位、共享绝对期限、外层退出守卫与受控 panic 捕获、任务集合在展开边界外、阻塞管理连接观察共享停止/线程退出、单次 join 后释放管理端点与存储日志，并按方案补充单元注入与真实进程偏序证据；故障注入与正常负载 200 ms 门槛分开报告，未实测注入逐项列明。未自签 PASS，未启动 QA、CAB-009、CAB-008-WIN/32；方案起草人不参与该设计/落实的独立 PASS，交回项目负责人独立核对最终实现并组织 QA。证据与未实测项见实施报告 R03 整改记录（本机工作记录，不随仓库发布）。沿用全部前序未验证项与无发布/部署授权。

独立评审与最终 QA（记录既有结论，不改写评审/QA 原文）：实施过程（首轮 `b03109c` → R01 返工 `c3d7e75` → R02 整改 `0c3fc80d85f7f044b8b8450f012cf9534954fd8d` → R03 方案实施 `cb40868c1fc2d012e42709dad1479aa0720c0b53` → R04 整改即最终实现 `4404bd2a12baa01a30b1888852c592f755c7777a`）；评审人未参与实现并作早期独立评审 R01 BLOCKED（记录（本机工作记录，不随仓库发布），`3b2d419`）、R02/R03 FIX_REQUIRED（记录（本机工作记录，不随仓库发布），`5c01fa1`；记录（本机工作记录，不随仓库发布），`27777ee`），两轮同类生命周期问题后项目负责人暂停第三轮局部补丁，由评审人生成[停止与线程退出协调方案](docs/architecture/2026-12-14-CAB-008-停止与线程退出协调方案.md)（`0078748`），项目负责人独立核对设计 PASS（核对记录（本机工作记录，不随仓库发布），`3c13f35`，仅设计可实施性，非实现或 QA 放行）；R04 独立评审 FIX_REQUIRED（记录（本机工作记录，不随仓库发布），`5a16c2b`），实施人三项整改后项目负责人 R05 独立复审 **PASS**（R05 记录（本机工作记录，不随仓库发布），记录提交 `e5404dcc4a850804502fb391b0d8d1fa4814f43c`）与独立 QA **PASS**（QA 记录（本机工作记录，不随仓库发布），QA 记录提交 `52ebf7a7468efa2402c4772f97fbe5ed12ff82de`，即 QA 交付时 main HEAD）。项目负责人未参与设计/实现生成，独立复跑 100/100 及真实进程 QA 25/25；同实现 Linux 五项 316/316、Windows 27 个测试程序与六项产物哈希已核验。版本角色区分：实现 SHA 为上列 `b03109c`/`c3d7e75`/`0c3fc80`/`cb40868`/`4404bd2`；评审/QA 记录提交为 `3b2d419`/`5c01fa1`/`27777ee`/`0078748`/`3c13f35`/`5a16c2b`/`e5404dc`/`52ebf7a`；实施报告与看板文档提交为 `2c44138`/`df88ecd`/`412f10f`（监听契约定稿）/`aae9b83`/`c14174b`/`75d6256` 及本次文档收口提交。历史 R01 BLOCKED 与 R02/R03/R04 FIX_REQUIRED 全部保留，不覆盖为通过。平台最终状态以 CAB-008 为准；CAB-008-WIN/32 待平台依赖唤醒，不手动触发。限制完整保留：Windows 仅编译链接口径（真机/ACL/常驻信号未验证）、GitHub CI 未实际执行、最低 Rust 1.85 未验证、OS 故障注入（accept 错误、线程创建/runtime 构建失败、新版绑定后日志刷新失败）与真实墙钟延迟/双顺序竞态未实测、永久阻塞及 panic=abort/双 panic 不保证优雅退出、短 `TMPDIR`/107 字节 socket 路径、断电/目录同步与外部编辑竞态、快照版本重启归零；本机默认 `127.0.0.1:8787`（可配数值回环/端口 0）与明文 HTTP 边界不变，无 TLS/HTTP2/WebSocket/健康拦截/远程目录/跨节点/TCP，无吞吐/长稳测量；无发布/部署授权。实施证据见实施报告（本机工作记录，不随仓库发布）。

## 运行可执行目标

`--version` 输出程序名、空格和版本号；`nexcabd` 无参数启动常驻守护进程，`nexcab status` 查询运行中的守护进程。

```sh
cargo run --bin nexcab -- --version
cargo run --bin nexcabd -- --version
```

期望输出分别为：

```text
nexcab 0.1.0
nexcabd 0.1.0
```

## Windows 优雅停止与使用兼容性变化（CAB-008-WIN-STOP）

Windows 版 `nexcabd` 现在以控制台信号作为正常停止入口：在附加控制台的会话中启动后，收到 `CTRL_C_EVENT` 或定向的 `CTRL_BREAK_EVENT`（控制台驱动或同控制台父进程 `CreateProcessW(..., CREATE_NEW_PROCESS_GROUP)` 后用 `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 子进程 PID)`）会进入与 Unix `SIGINT`/`SIGTERM` 相同的停止协调、预算与资源回收流程。

- **兼容性变化**：Windows 上**没有附加控制台时启动会明确报错并以非零退出码 1 退出**，不再作为无信号常驻进程运行；SSH 等无控制台会话需先创建/附加控制台（例如 `AllocConsole`，或由控制台驱动程序启动）。无控制台错误诊断不创建运行时资源。
- **启动取消分界**：最终停止检查（两条启动日志刷新且最终检查通过）之前观察到停止按启动取消处理：记录阶段、清理已取得资源并退出 1；分界之后纯信号且收尾成功退出 0。重复停止事件不重设 T0、只执行一次收尾，并保留并发失败位。
- **管理面**：Windows 命名管道改为按操作独立事件/`OVERLAPPED` 的服务端流；停止时可取消阻塞的 accept/读/写，普通客户端断连仅影响本连接，已写响应在停止后仍可完整读回；等待/取消/回收真实异常上报协调器并使退出码非零。不新增管理协议、端口或服务安装。
- 原关闭预算（排空/任务收齐 `T0+120ms`、线程目标 `T0+160ms`、总释放 `T0+200ms`）与失败非零要求保留；Linux 语义不变。原生验证矩阵、产物哈希、清理与未验证项见 CAB-008-WIN-STOP 实施报告与任务记录。历史 CAB-006/007/008 章节中的“Windows 常驻信号未实现”等表述仅描述当时验收基线，当前 Windows 行为以本节及 `crates/daemon/README.md`、`crates/platform/README.md` 为准。

## CI

`.github/workflows/ci.yml` 在 Linux 与 Windows 上执行格式检查、`--locked` 的 check、Clippy（警告视为错误）、test、build，并断言 `nexcab --version` 与 `nexcabd --version` 的版本输出。工作流仅使用 `contents: read` 权限。`Cargo.lock` 由主会话统一生成并提交，CI 通过 `--locked` 保证依赖清单一致。


