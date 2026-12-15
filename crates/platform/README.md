# nexcab-platform

> 依据代码版本：CAB-008 已验收实现提交 `4404bd2a12baa01a30b1888852c592f755c7777a`；CAB-008-WIN Windows 验证修订（2026-12-15）新增 Windows 显式受保护目录/密钥 DACL 与校验（见下文平台差异）。Linux 实际测试通过；Windows Server 2022 原生构建与真机验证见 CAB-008-WIN 报告，命名管道与目录 ACL 已实测，常驻信号仍未实现。

## 职责与边界

`nexcab-platform` 封装 NexCab 的平台差异，提供两部分能力：

1. **本机管理 IPC**：Linux 使用 Unix 域套接字，Windows 使用本机命名管道；提供端点解析、监听、连接、读写与权限/清理语义。管理面仅本机可达，不创建任何 TCP/UDP 网络监听。
2. **节点 home 目录与固定目录布局**：解析 `--home` 显式路径、`NEXCAB_HOME` 环境变量或平台默认目录（Unix `$HOME/.nexcab`、Windows `%USERPROFILE%\.nexcab`），按策略创建/校验私有目录并暴露 `config.toml`、`identity/`、`services/`、`data/`、`logs/`、`cache/`、SQLite 与日志路径。

边界之外：本 crate 不实现管理协议消息（`nexcab-protocol`）、管理服务循环（`nexcab-daemon::admin`）、守护进程生命周期（`nexcab-daemon`）或节点传输（`nexcab-transport`）。IPC 层只提供字节流和端点生命周期，不解析请求内容，也不做身份令牌鉴权。

## 适用场景与调用方式

- `nexcab-daemon` 启动时用 `HomeLayout::resolve`/`prepare` 准备目录、打开 SQLite/日志/身份文件，并用 `IpcListener::bind` 绑定管理端点；
- `nexcab-client` 用 `AdminEndpoint::default_for_user` 解析端点并通过 `IpcStream::connect` 连接守护进程；
- 测试使用 `AdminEndpoint::from_path` 或平台端点推导函数隔离临时目录。

```rust
use nexcab_platform::{AdminEndpoint, HomeLayout};

// Home precedence: explicit path, then NEXCAB_HOME, then HOME/USERPROFILE + .nexcab.
let layout = HomeLayout::resolve(None).expect("resolve home layout");
layout.prepare().expect("prepare private directories");

// Unix: $XDG_RUNTIME_DIR/nexcab/admin.sock; Windows: \\.\pipe\nexcab-admin-<USERNAME>.
let endpoint = AdminEndpoint::default_for_user().expect("resolve admin endpoint");
let _ = (layout.config_path(), layout.database_path(), endpoint);
```

## 主要公开接口

### 平台 IPC（`ipc` 模块）

| 接口 | 说明 |
|---|---|
| `AdminEndpoint` | `default_for_user()`；Unix 提供 `from_path`、`as_path`，Windows 提供 `from_pipe_name`、`as_pipe_path`；`Display` 输出端点字符串 |
| `IpcListener` | `bind(&AdminEndpoint)`、`endpoint()`；`accept()`；Unix 额外提供 `accept_timeout(Duration)`（Windows 命名管道阻塞等待连接） |
| `IpcStream` | `connect(&AdminEndpoint)`、`Read`/`Write`；Unix 额外提供 `set_nonblocking`、`wait_readable`、`wait_writable` |
| `IpcError` | `NotRunning`、`EndpointInUse`、`AccessDenied`、`EndpointOccupied`、`EndpointPathTooLong`、`MissingRuntimeDir`、`InsecureDirectory`、`InvalidEndpoint`、`Busy`、`Io` |

### 路径与 home 布局（`paths` 模块）

| 接口 | 说明 |
|---|---|
| 常量 | `ENV_HOME_VAR = "NEXCAB_HOME"`、`HOME_DIR_NAME = ".nexcab"`、`CONFIG_FILE_NAME`、`IDENTITY_DIR_NAME`、`SERVICES_DIR_NAME`、`DATA_DIR_NAME`、`LOGS_DIR_NAME`、`CACHE_DIR_NAME`、`DATABASE_FILE_NAME`、`LOG_FILE_NAME` |
| 路径解析 | `resolve_home_path(explicit, environment, platform_default)`、`platform_default_home()` |
| 目录策略 | `DirectoryPolicy::NotGroupOrWorldWritable`、`DirectoryPolicy::OwnerOnly`；`ensure_directory(path, policy)` |
| `HomeLayout` | `resolve(explicit)`、`from_root(root)`、`root()`、`config_path()`、`identity_dir()`、`services_dir()`、`data_dir()`、`logs_dir()`、`cache_dir()`、`database_path()`、`log_path()`、`prepare()` |
| `HomeError` | `MissingHome`、`Io`、`InsecureDirectory`、`NotADirectory` |

`HomeLayout::prepare()` 创建/校验完整布局：根目录、`services/`、`data/`、`logs/`、`cache/` 拒绝 group/other 可写；`identity/` 使用更严格的仅属主可访问策略。Unix 新建目录显式设为 `0700`，不依赖 umask；已有目录必须是真实目录（拒绝符号链接），权限不符则拒绝。Windows 新建受管目录使用显式受保护 DACL（SDDL `D:P(A;OICI;GA;;;<当前用户 SID>)`，仅属主且可继承给子对象），已有目录与密钥文件按 DACL 校验：仅允许当前用户 SID、`NT AUTHORITY\SYSTEM`（`S-1-5-18`）与 `BUILTIN\Administrators`（`S-1-5-32-544`）；出现其他受托人、DACL 不可读或校验失败均拒绝（`InsecureDirectory`）。用户自定义父目录不会被递归改动，已有宽权限目录不会被静默修复。

## 平台差异与安全语义

### Linux / Unix

- 默认端点：`$XDG_RUNTIME_DIR/nexcab/admin.sock`；`XDG_RUNTIME_DIR` 缺失或为空返回 `MissingRuntimeDir`，不回退到 `/tmp`。
- socket 文件创建为 `0600`；父目录新建为 `0700`，已存在父目录必须属当前有效用户且 group/other 不可写（`InsecureDirectory`）。
- 绑定前不覆盖已有非 socket 文件（`EndpointOccupied`）；已有活动端点返回 `EndpointInUse`；崩溃遗留的旧 socket 在确认非活动后替换。
- 客户端拒绝连接非当前有效用户拥有的 socket，并在 Linux 上通过 `SO_PEERCRED` 校验对端有效用户；权限拒绝与属主不符均映射为 `AccessDenied`。
- 监听器 Drop 时按绑定时记录的 device/inode 守卫删除自己创建的 socket，避免误删替换后的端点。
- Unix socket 路径受 `sun_path` 长度限制（典型约 107 字节），极短 `TMPDIR`/`XDG_RUNTIME_DIR` 可能返回 `EndpointPathTooLong`。

### Windows

- 默认端点：`\\.\pipe\nexcab-admin-<USERNAME>`；管道创建带 `PIPE_REJECT_REMOTE_CLIENTS`，拒绝远程客户端。
- 创建管道时显式传入受保护 DACL，仅授权当前用户 SID（SDDL `D:P(A;;GA;;;<当前用户 SID>)`），不依赖进程默认安全描述符。
- 第一实例使用 `FILE_FLAG_FIRST_PIPE_INSTANCE`，同名管道已存在时返回 `EndpointInUse`；等待忙管道超时返回 `Busy`；客户端打开被拒返回 `AccessDenied`（不混用服务端绑定错误）。
- 命名管道对象在最后句柄关闭后自动消失，重启无残留端点文件。
- Windows 真机上的属主往返、同机非属主被拒及具体错误码取证尚未执行（CAB-006 上线条件保留）；当前仅证明 Windows 目标编译链接通过。

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/lib.rs`](src/lib.rs) | 模块导出与公共类型重导出 |
| [`src/paths.rs`](src/paths.rs) | home 解析、目录布局、私有目录创建与策略校验，含 7 项单元测试 |
| [`src/ipc/mod.rs`](src/ipc/mod.rs) | IPC 模块导出与平台条件编译选择 |
| [`src/ipc/endpoint.rs`](src/ipc/endpoint.rs) | `AdminEndpoint` 端点解析与显示，含 3 项单元测试 |
| [`src/ipc/error.rs`](src/ipc/error.rs) | `IpcError` 定义与显示文本 |
| [`src/ipc/unix.rs`](src/ipc/unix.rs) | Unix 域套接字监听/连接、权限校验、非阻塞等待与端点清理 |
| [`src/ipc/windows.rs`](src/ipc/windows.rs) | Windows 命名管道监听/连接、显式 DACL、忙碌/占用分类与句柄清理 |
| [`Cargo.toml`](Cargo.toml) | Unix `libc 0.2`；Windows `windows-sys 0.61.2`（Foundation/Security/Security_Authorization/Storage_FileSystem/System_IO/System_Pipes/System_Threading）；测试 `tempfile 3.27` |

## 上下游依赖关系

- **依赖**：Unix `libc 0.2`（直接依赖，原本已是传递依赖）；Windows `windows-sys 0.61.2`；测试 `tempfile 3.27`。不依赖任何工作区 crate。
- **上游调用方**：`nexcab-daemon`（home 布局、IPC 监听、`ShutdownAwareStream` 的 Unix 非阻塞等待）、`nexcab-client`（端点解析与连接）、`nexcab-cli`（端点解析与错误分类）。
- **不依赖**：`nexcab-protocol`、`nexcab-core`、`nexcab-transport`、`nexcab-gateway`。

## 已实现功能

- 跨平台管理端点解析与显示：Unix UDS 与 Windows 命名管道。
- 本机 IPC 监听/连接字节流，支持超时接受（Unix）、就绪等待（Unix）、非阻塞设置与读写。
- Linux 权限与生命周期防护：socket `0600`、父目录 `0700`、属主/`SO_PEERCRED` 校验、非 socket 占用拒绝、活动端点不覆盖、陈旧 socket 清理、Drop 按 device/inode 清理。
- Windows 安全基础：拒绝远程客户端、显式按当前用户 SID 的受保护 DACL、首实例标记、占用/忙碌错误分类、句柄自动清理；Windows 真机已实测属主往返与同机非属主访问被拒（`UnauthorizedAccessException`/Win32 5），见 CAB-008-WIN 报告。
- Windows 目录/文件权限：新建受管目录（含 home 根）使用显式受保护且可继承的仅属主 DACL（`CreateDirectoryW` + `SECURITY_ATTRIBUTES`），子目录、临时文件与 `node_key` 继承同一 DACL；已有目录与文件（`verify_private_file`）用 `GetNamedSecurityInfoW` + ACE 枚举校验，仅允许当前用户、`SYSTEM`、`Administrators`；不可信或无法判定一律拒绝启动。
- home 路径优先级（显式 > `NEXCAB_HOME` > 平台默认）、完整目录布局、`0700` 创建与私有权限校验（含符号链接拒绝）。

## 部分实现 / 原型 / 未实现项

- Windows 命名管道 ACL 与拒绝行为已在 Windows Server 2022 真机取证（属主往返、同机普通用户访问同一管道被拒、错误码 Win32 5 / `UnauthorizedAccessException` 0x80070005；CAB-008-WIN R01 与修复轮）。Windows 下没有 `accept_timeout`，也没有信号驱动的优雅停止支持（daemon 无 Windows 信号处理，只能被终止）。
- 管理 IPC 仅提供字节流与端点生命周期；协议版本、请求分派、错误响应由 `nexcab-protocol` 与 `nexcab-daemon::admin` 实现。
- Windows 目录/文件权限不再依赖默认 profile ACL：新建对象使用显式受保护仅属主 DACL，既有对象按 DACL 校验并在不可信时拒绝（不修复、不替换身份）；允许 `SYSTEM` 与 `Administrators` 受托人（本地管理员/SYSTEM 在 Windows 上本就具备完全访问能力）。非 Windows/非 Unix 平台仍跳过权限检查。
- 未实现跨平台文件锁；不提供网络监听、TLS 或管理面令牌鉴权。
- `nexcab-platform` 的 `ipc/windows.rs` 在 Linux 宿主上不参与编译，仅在 Windows 目标交叉编译链接中验证。

## 测试方式与平台验证现状

```sh
cargo test -p nexcab-platform --locked
```

- 单元测试：Linux 10 项（`paths.rs` 7 项：解析优先级、空值回退、布局创建与权限、目录策略等；`ipc/endpoint.rs` 3 项：Unix 端点推导、缺失 runtime dir、显示）；Windows 另增 `paths.rs` 4 项（受保护 DACL 创建与重复校验、非属主 ACE 拒绝身份目录、非属主可写根拒绝、密钥文件权限过宽拒绝），Windows 共 14 项。
- 跨平台集成行为主要由 `nexcab-daemon` 的 `admin_ipc`（23 项）、`admin_ipc_local`（2 项，Unix + Windows 条件测试）、`admin_daemon_e2e`（16 项 Unix）和 `nexcab-cli` 测试间接覆盖。
- Linux：CAB-008 基线 `4404bd2` 上全部通过（workspace 316/316，见 R05 复审（本机工作记录，不随仓库发布） 与 独立 QA（本机工作记录，不随仓库发布））。
- Windows 原生（`x86_64-pc-windows-msvc`，Windows Server 2022，CAB-008-WIN）：构建、单元测试与真机 ACL 已验证（14/14 单元测试与受保护 DACL 取证）；Windows 常驻信号仍未实现。
- GitHub CI 实际执行与最低 Rust 1.85 实跑仍未验证。

## 已知限制

- Unix 端点路径长度受 `sun_path` 限制；短 `TMPDIR`/非默认 `XDG_RUNTIME_DIR` 下建端点可能失败（`EndpointPathTooLong`）。
- 默认端点解析（`AdminEndpoint::default_for_user`）依赖 `XDG_RUNTIME_DIR`；显式测试端点可通过 `AdminEndpoint::from_path` 指定。
- Windows 上端点名基于 `USERNAME` 环境变量，空值回退为 `default`；同名管道冲突返回 `EndpointInUse`，不共享实例。
- 目录/文件权限校验：Unix 用权限位，Windows 用显式受保护 DACL 与 DACL 校验；其他平台跳过。既有宽权限目录/文件不会被修复，只会被拒绝；用户自定义父目录不被递归改动。
- `HomeLayout::prepare` 不创建 `config.toml` 或日志/SQLite 文件，文件创建由 `nexcab-daemon::runtime` 负责。
- 平台层不做请求大小限制、协议版本检查或超时重试；调用方需自行实现。

## 相关文档

- [工作区总览](../../README.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [Windows 管理管道权限决策](../../.agents/notes/decisions/2026-12-14-Windows管理管道权限.md)
- [运行目录与声明式服务配置决策](../../.agents/notes/decisions/2026-12-14-运行目录与声明式服务配置.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
- CAB-002 实施报告（本机工作记录，不随仓库发布）
- CAB-006 实施报告（本机工作记录，不随仓库发布）
