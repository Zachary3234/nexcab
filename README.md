# NexCab

NexCab 让你用一个本机 HTTP 地址访问多个服务。它面向可信局域网，目标是在不同设备之间发现和调用服务。

目前可以注册本机服务、按路径转发 HTTP 请求，并通过邀请建立节点授权与跨节点调用。TCP 后端已接入目录同步、回环端口自动映射、SSH 转发与映射管理（管理协议 1.0）：CLI 提供 `service show`/`service port` 远端映射命令与 `service list` 映射行，网关提供 `/tcp/` 跳转入口。P5 网关增强包含局域网监听与可选入站 token 认证、OS CA HTTPS 上游、隔离连接池核心以及本机/跨节点 WebSocket；连接池尚未接入生产代理路径，按阶段计划独立启用。Linux、Windows 与跨机实机验收结果及未验证项以阶段报告为准，不代表 Windows 全工作区通过；完整目标见[核心系统设计书](docs/architecture/2026-12-11-nexcab-核心系统设计书.md)。

## 快速开始

在仓库根目录使用 Rust 1.100.0；工具链由 `rust-toolchain.toml` 固定，最低支持版本为 Rust 1.100。首次准备源码还需要 Python 3 和 Git。Windows 需要 MSVC C++ 构建工具和已附加的控制台。Linux 两个终端须使用同一用户和相同的 `XDG_RUNTIME_DIR`。

```sh
python3 scripts/prepare-russh.py
cargo build --workspace --locked
./target/debug/nexcabd
```

Windows x64 未安装 NASM 时，可在构建前于 PowerShell 设置 `$env:AWS_LC_SYS_PREBUILT_NASM = "1"`，使用依赖随包提供的预编译对象。

保持守护进程运行，在另一个终端查询状态和服务列表。

```sh
./target/debug/nexcab status
./target/debug/nexcab service list
curl http://127.0.0.1:5080/api/directory
```

网关默认只监听本机。按[服务配置示例](crates/daemon/README.md#服务文件示例)登记上游，用 `./target/debug/nexcab reload` 重新读取配置。在守护进程终端按 Ctrl+C 停止。

[命令行用法](crates/cli/README.md) · [网关路由](docs/api/2026-12-14-本机HTTP网关协议.md) · [工程文档](docs/README.md) · [首次部署与安装指南](docs/deployment/2026-12-24-首次部署与安装指南.md)

准备 russh 必须在 Cargo 构建或测试开始前完成，不可与 Cargo 并行执行。

## 许可证

NexCab 源码采用 [MIT 许可证](LICENSE)。第三方依赖适用各自的许可证。
