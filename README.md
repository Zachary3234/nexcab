# nexcab

NexCab 工作区构建、本机管理 IPC（CAB-002）与 SSH 传输原型（CAB-003）入口。工作区使用 Rust 2024 edition、resolver 3，统一版本 0.1.0。第三方依赖按任务验证后锁定于 `Cargo.lock`：`nexcab-platform` 的 Windows 目标使用 `windows-sys 0.61.2`（传递依赖 `windows-link 0.2.1`）；`nexcab-transport` 使用 `russh 0.52.1` 与 `tokio 1.54.2`（传递依赖含 `windows-sys 0.59.0`，由 `home 0.5.11` 在 Windows 目标使用）。其余包暂无第三方依赖。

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

当前两个可执行入口仍只输出版本并退出；`nexcabd` 常驻与 CLI 管理命令由后续任务接入。工作区测试共 40 个：协议帧与最小消息 8 个、平台端点 3 个、Linux IPC 集成 15 个、跨平台往返 1 个、SSH 传输原型 13 个（Linux 实际执行，Windows 目标编译链接，真机运行待补）。Windows 命名管道运行、Windows 传输运行、GitHub CI 实际执行与最低 Rust 1.85 未验证。双平台验收进度见任务看板（本机工作记录，不随仓库发布）。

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


