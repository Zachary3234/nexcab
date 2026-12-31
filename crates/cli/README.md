# nexcab-cli

直接运行 `nexcab` 查看命令概览。以下示例假设终端可以找到 `nexcab`。使用解压包时，请从 `bin` 目录运行对应平台的客户端。

## 查找帮助

| 想了解的内容 | 命令 |
| --- | --- |
| 常用命令、快捷写法和管理退出码 | `nexcab` 或 `nexcab --help` |
| 节点入网、引用规则、别名与拨号地址 | `nexcab node --help` |
| 本机与远端服务、组管理和 TCP 映射 | `nexcab service --help` |
| 检查新版本、下载、离线升级、状态、恢复和升级退出码 | `nexcab update --help` |

四处 `--help` 都可写成 `-h`。`nodes`、`services`、`node list` 和 `service list` 后使用帮助选项时，显示对应的命令组帮助。查看帮助无需启动守护进程或指定数据目录，帮助写入标准输出，退出码为 0。

参数错误时，第一行说明原因，第二行提示应查看哪一组帮助。两行都写入标准错误。例如，运行 `nexcab service add` 时漏掉文件名会看到以下提示。

```text
nexcab: service add requires a TOML file path
Run 'nexcab service --help' for usage.
```

运行时错误保留各自的诊断和恢复建议。升级工具的 `--json` 报告不附加文本用法提示。

## 终端显示

交互终端会突出帮助标题、命令、节点、服务组和可复制的访问地址。绿色表示在线或健康，黄色表示连接中、缓存或暂不可用，红色表示离线、冲突或失败。状态始终有文字说明。邀请凭据、版本行和升级 JSON 保持纯文本。

- 默认 `NEXCAB_COLOR=auto`。标准输出和标准错误分别判断，重定向到文件或管道时默认不加样式。Windows 还要求该控制台已启用虚拟终端处理。
- `NEXCAB_COLOR=never` 关闭样式，`always` 显式允许在管道中保留样式。其他未知值回退为纯文本。
- 非空的 `NO_COLOR` 或 `TERM=dumb` 优先关闭全部样式，包括强制模式。

## 主要公开接口与二进制入口

```text
nexcab
├── -h, --help
├── --version
├── status
├── nodes [PEER]
├── services [TARGET | --local | --node <NODE> | --group <NODE:GROUP> | --entry <NODE:ENTRY>]
├── node
│   ├── -h, --help
│   ├── list [PEER]
│   ├── invite [--mode mutual|outbound] [--ttl <SECONDS>] [--allow-cidr <CIDR>]...
│   ├── join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
│   ├── revoke <PEER> [--direction inbound|outbound]
│   ├── alias <PEER> [<ALIAS>|--clear]
│   └── address <PEER> [<ADDRESS>...|--clear]
├── service
│   ├── -h, --help
│   ├── list [TARGET | --local | --node <NODE> | --group <NODE:GROUP> | --entry <NODE:ENTRY>]
│   ├── add <FILE> [--group <GROUP>]
│   ├── remove <GROUP>
│   ├── enable <GROUP>
│   ├── disable <GROUP>
│   ├── reload
│   └── set <NODE:ENTRY> --port <PORT|auto>
└── update
    ├── -h, --help
    ├── --check [--json]
    ├── --download <X.Y.Z> --expected-sha256 <SHA256> [--output-dir <DIR>] [--json]
    ├── --status
    ├── --archive <FILE> --expected-sha256 <SHA256>
    │   [--backup-dir <DIR>] [--service|--no-service] [--dry-run]
    ├── --recover
    └── --restore <BACKUP_DIR> --restore-prefix <NEW_DIR> --restore-home <NEW_DIR>
```

方括号表示可选项，尖括号表示要替换的参数，竖线表示任选一项。有子命令的一层只接受表中的命令和具名选项。自由文本由具名选项引入，也可作为叶子命令的位置参数。例如，使用 `services web`、`service list web` 或 `service list --node nas`。需值选项后接另一独立选项时会拒绝执行。`update` 的四种离线操作都接受 `[--prefix <DIR>] [--home <DIR>] [--json]`。

`--version` 显示本地客户端的软件版本，无需连接。`status` 查询当前用户的守护进程，依次输出 `daemon`、`software_version`、`node_id`、`schema_version`。两个程序可以位于不同目录，排查版本时请分别核对。版本来源见[版本策略](../../docs/protocols/2026-12-24-版本策略.md)。

## 节点管理

`nexcab nodes` 等同于 `nexcab node list`。两者按 ID 列出至少有一条有效关系的节点。每行包含节点 ID、设备显示名、本地别名、状态和离线原因。未设置的别名和不适用的离线原因显示 `-`，没有节点时输出为空。

```text
node: <id> name=<name> alias=<alias|-> state=<state> offline_reason=<reason|->
```

`nexcab node list <PEER>` 或 `nexcab nodes <PEER>` 单独显示 `node_id`、`name`、`alias`、`state` 和 `offline_reason`。状态包括 `online`、`connecting`、`offline` 和 `unavailable`。只有离线时才显示分类原因，例如 `missing_address` 或 `dial_failed`。未知、歧义或已撤销全部关系的节点无法查询详情。

使用 `nexcab nodes nas` 时，`nas` 可以是本地别名，也可以是 `nexcab nodes` 中实际列出的显示名。远端配置的名称不一定出现在本机列表中。

节点和服务查询一次最多接受一个目标。`list` 和 `show` 也可作为目标名称。显式空目标、节点或远端映射引用语法错误、多余参数都会在连接前退出 2。找不到目标或节点引用有歧义时退出 5。

### 邀请、加入与撤销

- `node invite` 签发一次性邀请，输出 `token`、`mode`、`expires_at` 和 `issuer`。默认 `--mode mutual` 允许双向调用，`--mode outbound` 只允许受邀方调用邀请方的共享服务。`--ttl` 的单位是秒，默认 600，可选 1–3600。请保管好 token。
- 重复使用 `--allow-cidr` 可限制邀请的首次入网来源，例如 `nexcab node invite --allow-cidr 192.168.0.0/16 --allow-cidr 2001:db8::/32`。对端 IP 命中任一网段即可使用邀请。每个网段必须是 IPv4 或 IPv6 的网络地址，主机位必须全为零。最多 32 项，使用逗号连接时最多 512 字节。结果按首次出现顺序回显规范化去重后的 `allowed_source_cidrs`。省略该选项时继续签发无限制邀请。
- `0.0.0.0/0` 和 `::/0` 允许相应地址族的全部来源，请按实际需要选择网段。签发方使用 TCP 对端 IP，经 NAT、端口转发或代理后可能看到转换后的地址。此限制仅在首次入网时检查。签发和使用受限邀请时，双方均需支持该功能。
- `node join` 使用邀请方的数值 IP 和端口、邀请 token 和通过独立可信渠道核对的 SSH 主机密钥指纹。`--token` 与 `--pin` 必填。指纹以 `SHA256:` 开头，邀请中的 `issuer` 是节点 ID，不能代作指纹。核对指纹后才发送 token。成功时输出操作 ID、模式、状态和各条授权记录。
- `node revoke` 默认撤销两个方向的关系。`--direction outbound` 撤销本机调用对方的关系，`--direction inbound` 撤销对方调用本机的关系。成功时每条撤销记录占一行。撤销不会替用户删除本机别名。

每个单值选项只能给一次。加入命令的错误提示不回显 token 和指纹。组网、节点诊断、地址和远程 TCP 错误按代码给出固定标签，完整字段和错误分类见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。

## 节点引用解析与本地别名

所有节点引用由本机守护进程解析。CLI 在节点查询中提交原始引用。网关的 `/node:<引用>/api/…`、`/node:<引用>/tcp/…` 和远端 TCP 映射命令使用相同的规则。引用最多 255 个字符，不能含控制字符。

| 形式 | 规则 |
| --- | --- |
| 完整 ID | 64 位小写十六进制，直接定位。授权和服务可见性仍单独检查。 |
| 短 ID | 取完整 ID 开头任意 4 至 63 位小写十六进制字符，奇数位也可。 |
| 显示名 | 精确匹配 `nexcab nodes` 中的 `name`，默认值为 `node-` 加 ID 前八位。不同节点的名称可以相同。 |
| 本地别名 | 用 `nexcab node alias` 设置。忽略 ASCII 大小写，只在本机有效。 |

短 ID 和显示名从有有效关系的节点中查找，包含离线节点。除完整 ID 外，守护进程同时匹配以上三类来源，再按完整 ID 去重。没有匹配或匹配到多个 ID 时拒绝操作。比如 `fe9` 只有三位，可以是别名或显示名。`abcd` 同时是一个节点的别名和另一个节点的 ID 前缀时，请用完整 ID 消除歧义。

- 本地别名按 ASCII 主机名校验。各段用点分隔，每段 1–63 个字符，首尾为英文字母或数字，段内还允许连字符，全名最多 253 个字符。可以用 `nas`、`3d-box`、`NAS.home`。不允许下划线、空段、首尾点、IP 字面量或完整节点 ID。
- 别名忽略 ASCII 大小写查找和判重，并保留设置时的拼写。一个节点最多一个别名，一个别名最多指向一个节点。别名只在本机当前用户的这份数据目录内生效，不参与 DNS 解析。
- 设备显示名仍按原文匹配。如果它以 `--` 开头，请在 `node alias`、`node address` 和 `node revoke` 中改用节点 ID 或已设置的别名。这三条命令将 `--` 开头的实参和 `-h` 视作选项。
- `node alias` 和 `node address` 后的第一个位置始终指定节点。`list`、`set`、`clear`、`remove` 都可以是设备名或别名，放在这个位置时按节点引用解析。

### 查看、设置和清除

| 操作 | 本地别名 | 拨号地址 |
| --- | --- | --- |
| 查看 | `nexcab node alias <PEER>` | `nexcab node address <PEER>` |
| 设置 | `nexcab node alias <PEER> nas.home` | `nexcab node address <PEER> 127.0.0.1:5022` |
| 清除 | `nexcab node alias <PEER> --clear` | `nexcab node address <PEER> --clear` |

省略值只读。单独传入显式空字符串 `""` 与 `--clear` 等效。若终端会丢弃空参数，使用 `--clear`。清除标记不能与其他值混用。

查看、设置和清除都需要守护进程运行。可用完整 ID 为尚未入网的节点预设别名，也可以在撤销关系后清除别名。查询或设置输出 `alias: <name|-> node_id: <id>`。查询时没有别名显示 `-`。重复设置相同值不改数据，大小写变化会更新拼写。占用其他节点的别名会被拒绝。清除输出 `alias removed: <name>`，没有可清除的别名时退出 5。

拨号地址由守护进程管理。每次设置传入 1–16 个 `IP:port` 或 `[IPv6]:port`，按给定顺序完整替换，规范化后保序去重。端口不能为 0，不能使用未指定地址。查询结果含节点 ID、来源和逐行地址。`override` 表示仅使用本地覆盖，`default` 表示使用入网记录。清除覆盖后恢复默认地址，无覆盖时也能清除成功。读取覆盖失败时暂停拨号。改地址不会改变密钥、指纹或授权。

## 服务管理

`nexcab services` 等同于 `nexcab service list`。总览先列本机组，再列有共享服务的节点。在线节点优先，同类按别名（未设置时取显示名）、显示名和节点 ID 排序。组和条目分别按 ID 排序。

```text
snapshot_version: 2

local:
  group: local-db (Database) enabled=true
    entry: 127.0.0.1:15432 id=db (Database) endpoint_type=tcp_port mode=direct

remote: node-9fcb90ff alias=nas state=online
  group: tools (Tools)
    entry: 127.0.0.1:50000 id=echo (Echo) endpoint_type=tcp_port mode=auto state=active
    entry: http://127.0.0.1:5080/node:nas/api/web/ id=web (Web) endpoint_type=http_path
```

服务查询统一使用 `service list`。`services` 是等价的简写，接受相同的目标和选项。一次查询可选择一个位置目标或一个选项。例如，运行 `services reload` 查看名为 `reload` 的组。

| 示例 | 查询结果 |
| --- | --- |
| `nexcab services --local` | 按本机快照显示本机组及访问地址。无需读取远端目录。 |
| `nexcab services web` | 先查本机组，显示完整配置。仅在组不存在时把目标当作节点引用。 |
| `nexcab service list --node nas` | 直接查节点，即使本机存在同名组。没有共享条目时显示 `(no shared services)`。 |
| `nexcab service list nas:tools` | 首先按条目 ID 查找，未命中再查同名组。均未找到时退出 5。 |
| `nexcab service list --group nas:tools` | 直接查远端组，即使节点上存在同名条目。 |
| `nexcab service list --entry nas:web` | 精确查询远端 HTTP 或 TCP 条目及其所属组，找不到条目时退出 5。 |

远端组和条目引用只按第一个冒号分隔。显示名含冒号时用别名或节点 ID。

HTTP 地址来自实际网关监听，通配监听显示同地址族的回环地址。远端 URL 优先用能唯一定位目标的别名，其次用显示名，再尝试从八位起的短 ID。若仍有歧义或路径过长，也会尝试四至七位的唯一短 ID。使用短 ID 时在节点行加括号注明。网关按原文匹配服务路径，已转义字符保持不变。需要重新编码才能形成有效 URI、被网关保留或无法唯一定位的 HTTP 地址显示 `- (unavailable)`。网关需要认证时仍须另行提供凭据。

离线或当前会话未确认的授权目录标为 `(cached)`。缓存地址、禁用组及未就绪的 TCP 映射标为 `(unavailable)`。节点行仅在有原因时列出 `offline_reason`。健康状态只显示明确的 `healthy` 或 `unhealthy`，只供参考。总览省略上游、认证和可见性配置。

目录查询需要管理协议 1.1。旧守护进程不支持时会提示升级。完整响应超过 64 KiB 时不输出部分目录，可缩小到本机、单个节点、组或条目。列表供人阅读，脚本如依赖原 `mapping:` 行或远端单条六字段输出，需相应调整。

```sh
nexcab service add ./web.toml
nexcab service add ./another-web.toml --group office/portal
nexcab service list web
nexcab service disable web
nexcab service enable web
nexcab service reload
```

- `service add <FILE> [--group <GROUP>]` 支持指定完整组 ID。例如指定 `--group office/portal` 写入 `services/office/portal.toml`，[分层布局](../daemon/README.md#配置示例)必须已启用。省略选项时，即使源文件位于子目录，也只按文件名导入根组。已有同名组时整组替换，省略的条目会移除，省略的可选字段恢复默认值。请在受管目录之外准备 UTF-8 TOML 文件。若源文件名以 `--` 开头，可用 `nexcab service add ./--name.toml --group name` 指定路径和组 ID。
- CLI 只发送一次登记请求。守护进程串行提交并校验完整快照。无效文件、路由冲突、查询响应超限或持久化失败会保留旧快照。成功后输出 `snapshot_version` 和 `notification`。远程目录发布是后续步骤，若返回 `publication_failed`，本机修改已经提交。
- `service enable`、`service disable`、`service remove` 使用完整组 ID。删除移除目标文件并保留父目录。直接在磁盘编辑了服务目录时，先检查内容再运行 `service reload` 加载整个目录。任何一组无效都会保留原快照。尚未加载的同名文件、外部修改或删除受到保护。
- `service set <NODE:ENTRY> --port <PORT>` 指定远端 TCP 条目在本机的回环端口，取值 1–65535。用 `--port auto` 恢复端口池自动分配。当前必须提供一次 `--port`，它可以位于目标之前或之后。变更结果包含来源节点、条目 ID、分配端口、模式、状态和最近错误。本机 TCP 服务直接使用上游端口。

## 检查新版本和下载

从独立安装或已核验的解包目录运行 `nexcab update --check`。指定版本下载时，必须提供从独立可信渠道取得的 SHA-256。只有这两项会主动访问 GitHub Releases。详见[检查和下载发行包](../../docs/guides/2026-12-24-升级迁移与恢复指南.md#检查和下载发行包)。

## 离线升级

从独立受信渠道取得目标归档的 SHA-256，核验归档后解包到自己控制的目录。以下命令在解包目录执行，`expected` 使用独立取得的受信摘要。已安装的 CLI 可以用 `nexcab update --help` 查看用法。执行维护使用解包目录内的配套程序。

```sh
prefix="$HOME/.local"
./bin/nexcab update --status --prefix "$prefix" --json
./bin/nexcab update --archive '../nexcab-0.1.0-linux-x86_64.tar.gz' --expected-sha256 "$expected" --prefix "$prefix" --dry-run
```

```powershell
$prefix = Join-Path $env:LOCALAPPDATA 'Programs\nexcab'
& .\bin\nexcab.exe update --status --prefix $prefix --json
& .\bin\nexcab.exe update --archive '..\nexcab-0.1.0-windows-x86_64.zip' --expected-sha256 $expected --prefix $prefix --dry-run
```

`--prefix` 定位原安装，`--home` 指原数据目录，`--json` 输出机器可读报告。相对路径以当前工作目录为准。

| 操作 | 行为 |
| --- | --- |
| `--status` | 查看安装位置、操作进度和可用备份信息 |
| `--archive <FILE> --expected-sha256 <SHA256>` | 校验目标包并执行升级。`--backup-dir` 指定备份目录，`--dry-run` 仅做预检。默认 `--service` 按托管服务原状态处理，`--no-service` 使用临时进程验证并保持停止。两者互斥 |
| `--recover` | 按现有账本续做允许自动恢复的中断步骤。无法确定现场状态时保留现场，提示手工处理 |
| `--restore <BACKUP_DIR>` | 从指定备份恢复到全新的 `--restore-prefix` 和 `--restore-home`。两者都必填，必须相互独立且与原安装隔离，不覆盖原安装 |

由包管理器安装时，使用原渠道管理程序文件。详细要求见[升级、迁移与恢复指南](../../docs/guides/2026-12-24-升级迁移与恢复指南.md)。

## 退出码

下表适用于日常管理命令。

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 2 | 用法错误（未知命令/子命令、缺少/多余参数、服务文件名不是 `.toml`、非法别名/节点引用语法等） |
| 3 | 守护进程未启动（管理端点无人监听） |
| 4 | 管理协议版本不兼容（major 不符、版本低于操作要求或服务端返回 `incompatible_version`） |
| 5 | 管理请求失败（端点解析失败、连接被拒、服务端错误响应、文件读取失败、帧/编解码错误、响应类型不符）、节点引用解析失败（未找到/歧义）、别名已占用或清除时无别名 |

`nexcab update` 单独约定退出码。0 表示成功，1 表示用法或内部错误，2 表示预检拒绝，3 表示切换前受阻，4 表示需要手动恢复。

## 职责与边界

管理操作使用当前用户的本机 IPC 端点。Linux 依赖 `XDG_RUNTIME_DIR`，Windows 使用命名管道。管理帧上限 64 KiB。CLI 不直接访问 SQLite 或 HTTP 网关。离线升级通过校验后的同包 `nexcabd` 独立进程执行。

别名保存在守护进程当前数据目录的 SQLite 数据库中，随[数据库备份和恢复](../../docs/guides/2026-12-24-升级迁移与恢复指南.md#本地别名备份与恢复)。CLI 终端的 `NEXCAB_HOME` 不会切换已连接的数据库。别名不会写入共享目录或传给对端。`nodes` 只列出有有效关系的节点，单独预设别名不会建立关系。

## 内部实现与源码地图

| 文件 | 职责 |
| --- | --- |
| [catalog.rs](src/catalog.rs) | 按节点展示服务目录、访问地址和可用性 |
| [style.rs](src/style.rs) | 终端能力判断与文本样式，见[显示回归](tests/terminal.rs) |
| [main.rs](src/main.rs) | 解析参数、调用管理客户端、组合和输出结果 |
| [update.rs](src/update.rs) | 检查解包布局、配套程序摘要，启动离线维护进程 |
| [Cargo.toml](Cargo.toml) | 二进制与依赖。管理通信由 [nexcab-client](../client/README.md)、[nexcab-protocol](../protocol/README.md) 和 [nexcab-platform](../platform/README.md) 提供 |

## 测试

运行 `cargo test --locked -p nexcab-cli`。集成测试覆盖[状态](tests/status_cli.rs)、[组网](tests/membership_cli.rs)、[节点和别名](tests/node_cli.rs)、[拨号地址](tests/node_address_cli.rs)、[服务组](tests/service_cli.rs)、[TCP 映射](tests/tcp_mapping_cli.rs)及[离线升级](tests/update_cli.rs)。Unix 管理端点测试不代表 Windows 原生行为。

## 相关文档

- [快速开始](../../README.md#快速开始)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [平台验证边界](../../tests/README.md#平台与模拟边界)
