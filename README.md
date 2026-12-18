# NexCab

NexCab 让你用一个本机 HTTP 地址访问多个服务。它面向可信局域网，目标是在不同设备之间发现和调用服务。

目前可以在 Linux 和 Windows 上注册本机服务、按路径转发 HTTP 请求，并通过命令行查看状态。跨节点调用和 TCP 端口映射属于[目标设计](docs/architecture/2026-12-11-nexcab-核心系统设计书.md)。

## 快速开始

在仓库根目录使用 Rust 1.85 或更高版本。Windows 需要 MSVC C++ 构建工具和已附加的控制台。Linux 两个终端须使用同一用户和相同的 `XDG_RUNTIME_DIR`。

```sh
cargo build --workspace --locked
./target/debug/nexcabd
```

保持守护进程运行，在另一个终端查询状态和服务列表。

```sh
./target/debug/nexcab status
./target/debug/nexcab service list
curl http://127.0.0.1:5080/api/directory
```

网关默认只监听本机。按[服务配置示例](crates/daemon/README.md#服务文件示例)登记上游，用 `./target/debug/nexcab reload` 重新读取配置。在守护进程终端按 Ctrl+C 停止。

[命令行用法](crates/cli/README.md) · [网关路由](docs/api/2026-12-14-本机HTTP网关协议.md) · [工程文档](docs/README.md)
