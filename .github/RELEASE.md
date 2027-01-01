## 新增功能

- 按节点和服务组展示 HTTP 地址和 TCP 映射，支持按本机、节点、组或条目筛选，并标记缓存和不可用的地址。@Zachary3234
- 支持按来源网段限制一次性邀请，两端均须支持。@Zachary3234
- 用 `service_layout = "tree"` 启用分层服务组，导入时可指定完整组路径。@Zachary3234
- 用 `mode = "startup"` 在启动时向获授权的已知节点尝试拨号一次。@Zachary3234
- 支持在线检查新版本，并使用独立可信的 SHA-256 校验下载的归档。@Zachary3234
- 命令行工具变更：@Zachary3234
  - `nexcab service list --local` — 只列本机服务
  - `nexcab service list --node nas` — 查看指定节点的服务
  - `nexcab service list --group nas:tools` — 查看指定远端服务组
  - `nexcab service list --entry nas:web` — 精确查询远端条目
  - `nexcab node invite --allow-cidr <CIDR>` — 签发限制来源网段的邀请
  - `nexcab service add web.toml --group office/portal` — 把文件导入指定服务组
  - ~~`nexcab service tcp <NODE:ENTRY> <PORT|auto>`~~ — 原用于固定远端 TCP 服务的本机映射端口或恢复自动分配。本版已移除，由 `nexcab service set` 取代
  - `nexcab service set <NODE:ENTRY> --port <PORT|auto>` — 用具名选项 `--port` 固定本机映射端口，用 `--port auto` 恢复自动分配
  - `nexcab service list` — 原先列出本机服务组与远端 TCP 映射，现在按节点和组分层显示本机与远端的 HTTP 和 TCP 服务
  - `nexcab service list <NODE:ENTRY>` — 原先只查远端 TCP 映射，现在先查远端 HTTP 或 TCP 条目，未命中再查同名组
  - `nexcab update --check` — 检查新版本
  - `nexcab update --download <X.Y.Z> --expected-sha256 <SHA256>` — 下载并校验发行包

## 体验优化

- 交互式终端突出服务地址和帮助标题，默认重定向输出为纯文本。@Zachary3234

## 问题修复

- Windows 安装器与守护进程统一使用 `%USERPROFILE%\.nexcab` 作为默认数据目录。@Zachary3234
- 修复命令选项漏值时误把下一个选项当作值的问题。@Zachary3234
- 为 SQLite 关闭和日志同步单独计时，修复它们耗尽运行时关停预算的问题。@Zachary3234

## 注意事项

- 从首版离线升级可保留配置与数据。请手动下载 v0.1.1 归档，用独立可信的 SHA-256 校验后解包。进入解包目录，使用其中的 `bin/nexcab`（Windows 用 `.\bin\nexcab.exe`）运行 `update --archive <FILE> --expected-sha256 <SHA256> --dry-run [--home <DIR>]` 预检，`<FILE>` 填写已校验的原归档路径。@Zachary3234
- 首版 Windows 安装器通常使用 `%LOCALAPPDATA%\nexcab\home`。升级时以安装记录中的数据目录为准，若原目录与新版默认值不同，用 `--home` 指定原目录。@Zachary3234
- 旧的 TCP 映射端口设置命令已移除，升级前请按命令清单更新脚本。服务列表改为分层输出，依赖旧 `mapping:` 行或 `assigned_port:` 字段的脚本也需要更新。@Zachary3234

## New Features

- Added HTTP and TCP listings with local, node, group, and entry filters and markers for cached or unavailable addresses. by @Zachary3234
- Added source network restrictions for one-time invitations, requiring support on both peers. by @Zachary3234
- Added nested service groups through `service_layout = "tree"`, with full group paths for imports. by @Zachary3234
- Added `mode = "startup"` to dial each known, authorized peer once at startup. by @Zachary3234
- Added online update checks and archive downloads verified against an independently trusted SHA-256. by @Zachary3234
- CLI changes: by @Zachary3234
  - `nexcab service list --local` — List local services only
  - `nexcab service list --node nas` — Show services for a specific node
  - `nexcab service list --group nas:tools` — Show a remote service group
  - `nexcab service list --entry nas:web` — Look up an exact remote entry
  - `nexcab node invite --allow-cidr <CIDR>` — Create an invitation restricted to source networks
  - `nexcab service add web.toml --group office/portal` — Import a file into a specific service group
  - ~~`nexcab service tcp <NODE:ENTRY> <PORT|auto>`~~ — Previously pinned a local port for a remote TCP service or restored automatic allocation. Removed in this release and replaced by `nexcab service set`
  - `nexcab service set <NODE:ENTRY> --port <PORT|auto>` — Pin a local mapping port with `--port` or restore automatic allocation with `--port auto`
  - `nexcab service list` — Previously listed local service groups and remote TCP mappings. Now groups local and remote HTTP and TCP services by node and group
  - `nexcab service list <NODE:ENTRY>` — Previously looked up remote TCP mappings only. Now looks up a remote HTTP or TCP entry first, then falls back to a group with the same name
  - `nexcab update --check` — Check for a new version
  - `nexcab update --download <X.Y.Z> --expected-sha256 <SHA256>` — Download and verify a release archive

## Improvements

- Highlighted service addresses and help headings in terminals, with plain text by default when redirected. by @Zachary3234

## Bug Fixes

- Aligned the Windows installer and daemon on `%USERPROFILE%\.nexcab` as the default data directory. by @Zachary3234
- Fixed CLI options consuming the next flag when a required value was missing. by @Zachary3234
- Fixed SQLite close and log sync exhausting the runtime shutdown budget by giving them a separate deadline. by @Zachary3234

## Important Notes

- The offline upgrade from the first release preserves configuration and data. Manually download the v0.1.1 archive, verify it against an independently trusted SHA-256 digest, and extract it. From the extracted directory, run `update --archive <FILE> --expected-sha256 <SHA256> --dry-run [--home <DIR>]` with the included `bin/nexcab` (`.\bin\nexcab.exe` on Windows), using the path to the verified original archive for `<FILE>`. by @Zachary3234
- The first Windows installer usually used `%LOCALAPPDATA%\nexcab\home`. Keep the data directory in your installation record and pass it with `--home` if it differs from the new default. by @Zachary3234
- The old TCP mapping port command was removed. Update scripts using the command list before upgrading. The service list now uses grouped output, so update scripts that parse the old `mapping:` line or `assigned_port:` field. by @Zachary3234
