# nexcab

NexCab 工作区构建、本机管理 IPC（CAB-002）、SSH 传输原型（CAB-003）、节点协议基线（CAB-004）与初始化流程（CAB-005）入口。工作区使用 Rust 2024 edition、resolver 3，统一版本 0.1.0。第三方依赖按任务验证后锁定于 `Cargo.lock`：`nexcab-platform` 的 Windows 目标使用 `windows-sys 0.61.2`（传递依赖 `windows-link 0.2.1`）；`nexcab-transport` 使用 `russh 0.52.1` 与 `tokio 1.54.2`（传递依赖含 `windows-sys 0.59.0`，由 `home 0.5.11` 在 Windows 目标使用）；`nexcab-protocol` 使用 `rmp 0.8.15`、`rmp-serde 1.3.1` 与 `serde 1.0.230`（`serde_derive`）；`nexcab-daemon` 使用 `nexcab-transport`（内部路径依赖，复用节点密钥编解码）与 `rusqlite 0.37.0`（`bundled` 特性，传递 `libsqlite3-sys 0.35.0`），仅在测试使用 `tempfile 3.27.0`（`nexcab-platform` 测试亦使用同一锁定版本）。`Cargo.lock` 共锁定 205 个包。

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
| Windows | `\\.\pipe\nexcab-admin-<USERNAME>` | 使用 `PIPE_REJECT_REMOTE_CLIENTS` 拒绝远程客户端；首个实例使用 `FILE_FLAG_FIRST_PIPE_INSTANCE`，同名管道已存在时返回 `EndpointInUse`；沿用进程默认安全描述符（标准令牌下为创建用户、LocalSystem、Administrators），显式按用户收紧 ACL 留待后续 |

### 端点清理与重启

- Linux：绑定前检查端点。活跃 socket（连接成功）返回 `EndpointInUse`；残留 socket（连接返回 `ConnectionRefused`）删除后重建；路径被非 socket 文件占用返回 `EndpointOccupied` 且不删除文件。监听器 Drop 时按绑定时记录的 `(dev, ino)` 匹配后删除 socket 文件，正常关闭后端点自动清理。
- Windows：命名管道对象在最后一个句柄关闭后由内核销毁，不留端点文件；重启后重新 `bind` 即可。
- 重启语义：监听器正常 Drop 或模拟崩溃遗留 socket 后，同一端点重新绑定即可继续服务。当前服务端每次 `serve_one` 处理一个连接，并发 accept 留给后续任务。

### 帧与错误语义

- 帧格式：4 字节大端负载长度 + 负载，单帧负载上限 64 KiB（`MAX_ADMIN_FRAME_BYTES`）。超限长度在分配负载前拒绝（`FrameTooLarge`）；帧边界前的干净 EOF 返回 `Ok(None)`，头部或负载中途断开返回 `Truncated`。CAB-002 只定义最小 `ping` / `pong` 消息，完整管理协议由 CAB-006 定义。
- 客户端错误（`AdminError`）：`Ipc`（未启动为 `IpcError::NotRunning`；Windows 实例均忙且等待超时为 `IpcError::Busy`）、`Frame`、`ConnectionClosed`（未收到响应服务端关闭）、`Decode`（未知消息）、`UnexpectedMessage`。
- 服务端错误（`ServeError`）：`Ipc`、`Frame`、`Decode`、`UnexpectedMessage`。干净断连在帧边界返回 `Ok(已响应请求数)`；截断帧、超限帧或未知消息只关闭当前连接并返回对应错误，监听器保持可用。

当前两个可执行入口仍只输出版本并退出；`nexcabd` 常驻与 CLI 管理命令由后续任务接入。CAB-004 交付时工作区测试 73 个（CAB-005 R02 返工后为 119 个，见下一节）：协议库单元 15 个（含既有管理帧/消息 8 个与节点协议 7 个）、节点协议集成 18 个、嵌套分配回归 1 个、平台端点 3 个、Linux IPC 集成 15 个、跨平台往返 1 个、SQLite 目录快照 7 个、SSH 传输原型 13 个（Linux 实际执行，Windows 目标编译链接，真机运行待补）。Windows 命名管道运行、Windows 传输运行、Windows SQLite 运行、GitHub CI 实际执行与最低 Rust 1.85 未验证。双平台验收进度见任务看板（本机工作记录，不随仓库发布）。

## 初始化与本机身份（CAB-005）

`nexcab-platform` 新增路径与布局模块，`nexcab-daemon` 提供身份、日志、SQLite 迁移与生命周期；`nexcab-transport` 的 `NodeKeypair` 增加 OpenSSH 编解码、Ed25519 限制与 `node_id`。

| 模块 | 说明 |
|---|---|
| `platform::paths` | `HomeLayout::resolve` 按 `--home` → `NEXCAB_HOME` → 平台默认（Unix `$HOME/.nexcab`，Windows `%USERPROFILE%\.nexcab`）解析；布局为 `config.toml`、`identity/`、`services/`、`data/`、`logs/`、`cache/`；新建目录 Unix `0700`，拒绝符号链接与非目录，沿用 CAB-002 的 group/other 可写校验，`identity/` 要求 group/other 无任何权限位 |
| `daemon::identity` | `identity/node_key` 保存 OpenSSH Ed25519 私钥；`node_id` 为公钥 SHA-256 指纹小写 hex（64 字符）；首次创建用同目录临时文件 + `sync_all` + `hard_link` 原子且不覆盖，重复初始化复用已有身份，并发初始化收敛到首次写入；损坏、非 Ed25519、权限过宽（Unix `0600`）或符号链接/非普通文件均拒绝且不替换；`Debug` 与错误不输出私钥 |
| `daemon::logging` | 追加写 `logs/nexcabd.log`（Unix `0600`），单行 `<unix-seconds> <LEVEL> <message>`；PEM 块替换为 `[redacted]`，换行折叠为空格；运行日志只记录 `node_id`、路径与 schema 版本 |
| `daemon::storage` | `PRAGMA user_version` 版本化迁移，当前 v1 建 `directory_snapshots` 基线表；迁移版本须从 1 连续，每个迁移在 immediate 事务内执行并写版本号，失败回滚且保留前一版本；高于支持版本返回 `UnsupportedSchemaVersion`；`IF NOT EXISTS` 可无损接管 CAB-004 无版本基线库。提交版本前（以及每次打开已标版本库时）用 `PRAGMA table_xinfo` 验证 `directory_snapshots` 恰为四个非隐藏/非生成列（声明的类型与 NOT NULL）、表定义无 `CHECK` 约束；遍历全部唯一索引，要求键列为单列 `BINARY` 排序 `node_id` 且至少一个非部分约束作 `ON CONFLICT(node_id)` 目标（保留标准主键与纯 `UNIQUE(node_id)`）；否则返回 `IncompatibleSchema` 并保持原表结构、数据与 `user_version` 不变（R01/R02 返工） |
| `daemon::directory_store` | `DirectoryStore::open` 先执行迁移；新增 `schema_version()` 与 `close()`，原快照读写与错误语义不变 |
| `daemon::runtime` | `DaemonRuntime::initialize(_in)` 串行执行：准备私有目录 → 确保 `config.toml`（缺失时创建英文注释占位，不覆盖已有文件）→ 打开日志 → 加载/创建身份 → 打开并迁移 SQLite；`shutdown()` 刷盘关闭日志与 SQLite 连接、可重复调用，关闭后拒绝 store 访问；`Drop` 兜底关闭。未接入管理协议或常驻循环（属 CAB-006） |

验证（R02 返工后）：Linux `Linux 7.0.0-48-generic x86_64`、`rustc/cargo 1.100.0`、离线、`CARGO_HOME=target/cab004-cargo-home`、`TMPDIR=/tmp`（IPC 测试需短临时路径，`admin_ipc` 受 Unix socket `sun_path` 107 字节限制）、全新目录 `CARGO_TARGET_DIR=$PWD/target/verify-cab005-r02-linux`。`cargo fmt --all -- --check`、`cargo check --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、`cargo build --workspace --locked` 全部退出 0；**119/119** 通过（既有 73 + 新增 46：平台路径单元 7、传输密钥单元 4、`identity` 9、`storage_migrations` 18、`runtime_lifecycle` 7、`shutdown_resources` 1）。`nexcab`/`nexcabd` 输出版本不变。首轮交付 108/108（新增 35），R01 返工 115/115（新增 42），R02 返工增加 4 项迁移结构校验测试（`storage_migrations` 14→18）。测试覆盖重复初始化与并发初始化身份稳定、重启一致、损坏/不安全/符号链接与只读目录失败路径、触发器模拟的 SQLite 写入回滚、迁移 v1 失败与 v2 部分失败回滚、旧库接管与读写重启、新版本拒绝、`directory_snapshots` 同名不兼容表（`x TEXT`、缺列/多列/类型不符/可空、生成列 VIRTUAL/STORED 含 hidden 标志、缺失/错列/复合/部分/表达式唯一约束、`UNIQUE(version)` 等额外唯一约束、CHECK 约束、非 BINARY 排序唯一键）在版本 0 与已标版本 1 下均拒绝且结构/数据与版本不变、标准主键与纯 `UNIQUE(node_id)` 对照表同版本两节点独立写入并重启读回、PEM 日志脱敏、25 次初始化/关闭后 Linux 描述符不增长。

Windows 目标（`x86_64-pc-windows-gnu`，容器 `nexcab-win-cross:local`，离线，R02 返工后全新目录 `verify-cab005-r02-win`）：`cargo build --workspace --locked --target x86_64-pc-windows-gnu` 与 `cargo test --workspace --locked --no-run --target x86_64-pc-windows-gnu` 均退出 0 且无警告，含新增测试可执行文件链接产出；Windows 真机运行、GitHub CI 实际执行与最低 Rust 1.85 仍未验证。范围边界：不实现管理协议/CLI/常驻（CAB-006）、TOML 参数解析（CAB-006/007）或服务注册；`config.toml` 仅为不覆盖的占位文件。

## 运行可执行目标

两个程序无参数运行时输出程序名、空格和版本号：

```sh
cargo run --bin nexcab
cargo run --bin nexcabd
```

期望输出分别为：

```text
nexcab 0.1.0
nexcabd 0.1.0
```

## CI

`.github/workflows/ci.yml` 在 Linux 与 Windows 上执行格式检查、`--locked` 的 check、Clippy（警告视为错误）、test、build，并断言 `nexcab` 与 `nexcabd` 的无参数版本输出。工作流仅使用 `contents: read` 权限。`Cargo.lock` 由主会话统一生成并提交，CI 通过 `--locked` 保证依赖清单一致。


