# NexCab

NexCab 让你通过一个本机 HTTP 地址访问可信局域网中的多个服务。你可以注册本机服务，按路径转发 HTTP 请求，也可以通过邀请授权其他节点调用服务。

- **HTTP 和 WebSocket** 支持本机与跨节点转发。网关默认只监听本机，入站使用明文 HTTP。局域网监听和访问令牌认证需要显式配置。连接 HTTPS 上游时使用系统信任的证书。连接池尚未接入生产转发路径。
- **TCP** 服务随目录同步，通过 SSH 转发到本机回环端口。使用 `service list`、`service show` 和 `service port` 查询或管理映射，也可以通过网关的 `/tcp/` 入口跳转。停止服务后，映射端口可能暂时无法重新绑定。

## 平台与已知限制

首发面向 Linux 和 Windows 的 x86_64 平台。macOS 尚未验证。安装包的校验、安装和卸载见[首次部署与安装指南](docs/deployment/2026-12-24-首次部署与安装指南.md)，备份、版本切换和故障恢复见[升级、迁移与恢复指南](docs/deployment/2026-12-24-升级迁移与恢复指南.md)。卸载默认保留身份、配置和业务数据。

已验证的范围包括两平台的前台运行和跨机调用。Windows 仍有一项历史测试失败未复验。实际系统服务安装、Windows 服务账户凭据和重启后的行为有待手动核验。当前版本尚未完成长时间稳定性和完整性能测试。

## 快速开始

从源码运行需要 Git、Python 3 和仓库固定的 Rust 1.100.0。Linux 需要 C 编译器和 CMake，两个终端须使用同一用户和相同的非空 `XDG_RUNTIME_DIR`。Windows 需要 MSVC C++ 构建工具和已附加的控制台。没有 NASM 时，可在构建前于 PowerShell 设置 `$env:AWS_LC_SYS_PREBUILT_NASM = "1"`，使用依赖自带的预编译对象。

在仓库根目录按顺序运行以下命令。Windows 上可将 `python3` 替换为 `python`，程序名分别为 `nexcabd.exe` 和 `nexcab.exe`。

```sh
python3 scripts/prepare-russh.py
cargo build --workspace --locked
./target/debug/nexcabd
```

保持守护进程运行，在另一个终端查询状态和服务列表。Windows PowerShell 可用 `Invoke-RestMethod http://127.0.0.1:5080/api/directory` 执行最后一条查询。

```sh
./target/debug/nexcab status
./target/debug/nexcab service list
curl http://127.0.0.1:5080/api/directory
```

按[服务配置示例](crates/daemon/README.md#服务文件示例)登记上游，用 `./target/debug/nexcab reload` 重新读取配置。在守护进程终端按 Ctrl+C 停止。

[命令行用法](crates/cli/README.md) · [网关路由](docs/api/2026-12-14-本机HTTP网关协议.md) · [工程文档](docs/README.md)

## 源码离线构建

预先备齐上述工具和 `Cargo.lock` 所需的依赖，并将 `russh-0.66.2.crate` 放在 `target/russh-patched/` 下。[准备脚本](scripts/prepare-russh.py)会核对归档摘要并应用仓库内补丁。等脚本成功退出后再运行 Cargo。清理 `target` 后须重新准备归档。

```sh
python3 scripts/prepare-russh.py --offline
cargo build --workspace --locked --offline
```

依赖版本和补丁范围见[依赖与工具链选型](docs/development/2026-12-19-依赖与工具链选型.md)。后续设计见[核心系统设计书](docs/architecture/2026-12-11-nexcab-核心系统设计书.md)。

## 许可证

NexCab 自有代码采用 [MIT 许可证](LICENSE)。第三方组件保留各自的许可和署名。可查看 [Rust 依赖与 russh 补丁声明](packaging/THIRD-PARTY-NOTICES.txt)和 [Windows 升级组件声明](packaging/windows/THIRD-PARTY-NOTICES.txt)。离线安装包在 DEPENDENCIES.md 中附带对应文本。
