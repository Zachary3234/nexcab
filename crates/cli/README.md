# nexcab-cli

`nexcab` 是命令行客户端。运行 `nexcab --help` 查看日常命令，运行 `nexcab update --help` 查看离线升级用法。以下命令假设当前终端可以找到可执行文件。若直接使用解压包，请从 `bin` 目录启动对应平台的程序。

## 主要公开接口与二进制入口

```text
nexcab
├── -h, --help
├── --version
├── status
├── nodes [PEER]
├── services [GROUP|NODE:ENTRY]
├── node
│   ├── list [PEER]
│   ├── invite [--mode mutual|outbound] [--ttl <SECONDS>]
│   ├── join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
│   ├── revoke <PEER> [--direction inbound|outbound]
│   ├── alias <PEER> [<ALIAS>|--clear]
│   └── address <PEER> [<ADDRESS>...|--clear]
├── service
│   ├── list [GROUP|NODE:ENTRY]
│   ├── add <FILE>
│   ├── remove <GROUP>
│   ├── enable <GROUP>
│   ├── disable <GROUP>
│   ├── reload
│   └── tcp <NODE:ENTRY> <PORT|auto>
└── update
    ├── -h, --help
    ├── --status
    ├── --archive <FILE> --expected-sha256 <SHA256>
    │   [--backup-dir <DIR>] [--service|--no-service] [--dry-run]
    ├── --recover
    └── --restore <BACKUP_DIR> --restore-prefix <NEW_DIR> --restore-home <NEW_DIR>
```

方括号表示可选项，尖括号表示要替换的参数，竖线表示任选一项。`update` 除帮助外的四种操作都接受 `[--prefix <DIR>] [--home <DIR>] [--json]`。

`--version` 显示本地客户端的软件版本，无需连接。`status` 查询当前用户的守护进程，依次输出 `daemon`、`software_version`、`node_id`、`schema_version`。两个程序可以位于不同目录，排查版本时请分别核对。版本来源见[版本与发布规则](../../docs/development/2026-12-24-版本与发布规则.md)。

## 节点管理

`nexcab nodes` 等同于 `nexcab node list`。两者按 ID 列出至少有一条有效关系的节点。每行包含节点 ID、设备显示名、本地别名、状态和离线原因。缺失项显示 `-`，没有节点时输出为空。

```text
node: <id> name=<name|-> alias=<alias|-> state=<state> offline_reason=<reason|->
```

`nexcab node list <PEER>` 或 `nexcab nodes <PEER>` 单独显示 `node_id`、`name`、`state` 和 `offline_reason`。状态包括 `online`、`connecting`、`offline` 和 `unavailable`。只有离线时才显示分类原因，例如 `missing_address` 或 `dial_failed`。未知、歧义或已撤销全部关系的节点无法查询详情。

使用 `nexcab nodes nas` 时，`nas` 可以是本地别名，也可以是 `nexcab nodes` 中实际列出的显示名。远端配置的名称不一定出现在本机列表中。

节点和服务查询一次最多接受一个目标。`list` 和 `show` 也可作为目标名称。显式空目标、节点或远端映射引用语法错误、多余参数都会在连接前退出 2。找不到目标或节点引用有歧义时退出 5。

### 邀请、加入与撤销

- `node invite` 签发一次性邀请，输出 `token`、`mode`、`expires_at` 和 `issuer`。默认 `--mode mutual` 允许双向调用，`--mode outbound` 只允许受邀方调用邀请方的共享服务。`--ttl` 的单位是秒，默认 600，可选 1–3600。请保管好 token。
- `node join` 使用邀请方的数值 IP 和端口、邀请 token 和通过独立可信渠道核对的 SSH 主机密钥指纹。`--token` 与 `--pin` 必填。指纹以 `SHA256:` 开头，邀请中的 `issuer` 是节点 ID，不能代作指纹。核对指纹后才发送 token。成功时输出操作 ID、模式、状态和各条授权记录。
- `node revoke` 默认撤销两个方向的关系。`--direction outbound` 撤销本机调用对方的关系，`--direction inbound` 撤销对方调用本机的关系。成功时每条撤销记录占一行。撤销不会替用户删除本机别名。

每个单值选项只能给一次。加入命令的错误提示不回显 token 和指纹。组网、节点诊断、地址和远程 TCP 错误按代码给出固定标签，完整字段和错误分类见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。

## 节点引用解析与本地别名

`<PEER>` 可以是完整的 64 位小写十六进制节点 ID、4–63 位小写十六进制 ID 前缀、设备显示名或本地别名。完整 ID 直接使用。其他引用在本地合并所有匹配结果，指向多个节点或找不到节点时拒绝操作，不会发送变更请求。引用最多 255 个字符，不能含控制字符。

- 本地别名按 ASCII 主机名校验。各段用点分隔，每段 1–63 个字符，首尾为英文字母或数字，段内还允许连字符，全名最多 253 个字符。可以用 `nas`、`3d-box`、`NAS.home`。不允许下划线、空段、首尾点、IP 字面量或完整节点 ID。
- 别名忽略 ASCII 大小写查找和判重，并保留设置时的拼写。一个节点最多一个别名，一个别名最多指向一个节点。别名只在本机当前用户的这份数据目录内生效，不参与 DNS 解析。
- 设备显示名仍按原文匹配。如果它以 `--` 开头，请在 `node alias`、`node address` 和 `node revoke` 中改用节点 ID 或已设置的别名。这三条命令将 `--` 开头的实参视作选项。
- `node alias` 和 `node address` 后的第一个位置始终指定节点。`list`、`set`、`clear`、`remove` 都可以是设备名或别名，放在这个位置时按节点引用解析。

### 查看、设置和清除

| 操作 | 本地别名 | 拨号地址 |
| --- | --- | --- |
| 查看 | `nexcab node alias <PEER>` | `nexcab node address <PEER>` |
| 设置 | `nexcab node alias <PEER> nas.home` | `nexcab node address <PEER> 127.0.0.1:5022` |
| 清除 | `nexcab node alias <PEER> --clear` | `nexcab node address <PEER> --clear` |

省略值只读。单独传入显式空字符串 `""` 与 `--clear` 等效。若终端会丢弃空参数，使用 `--clear`。清除标记不能与其他值混用。

按完整 ID 查看、设置或清除本地别名时，守护进程可以不运行。查询或设置输出 `alias: <name|-> node_id: <id>`。设置相同映射不重写文件。移除返回 `alias removed: <name>`，没有可移除的别名时退出 5。

拨号地址由守护进程管理。每次设置传入 1–16 个 `IP:port` 或 `[IPv6]:port`，按给定顺序完整替换，规范化后保序去重。端口不能为 0，不能使用未指定地址。查询结果含节点 ID、来源和逐行地址。`override` 表示仅使用本地覆盖，`default` 表示使用入网记录。清除覆盖后恢复默认地址，无覆盖时也能清除成功。读取覆盖失败时暂停拨号。改地址不会改变密钥、指纹或授权。

## 服务管理

`nexcab services` 等同于 `nexcab service list`。两者先请求本机组和远端 TCP 映射，均成功后才打印结果。没有映射时只显示本机部分。查询失败会返回错误，避免把查询失败误读成没有映射。

指定一个目标可直接查看详情。例如，`nexcab services web` 查询本机服务组 `web`，`nexcab services nas:mysql` 查询节点 `nas` 上服务条目 `mysql` 的本机 TCP 映射。

```sh
nexcab service add ./web.toml
nexcab service list web
nexcab service disable web
nexcab service enable web
nexcab service reload
```

- **`service add <FILE>` 按文件名确定组 ID。** 例如 `web.toml` 对应 `web`。组不存在就新建，已有同名组就用文件中的定义整组替换。未列出的条目会移除，省略的可选字段回到默认值。请在受管的 `services/` 目录之外准备输入文件。输入需为 UTF-8 TOML，文件名须能用 UTF-8 表示且以 `.toml` 结尾。
- CLI 只发送一次登记请求。守护进程串行提交并校验完整快照。无效文件、路由冲突、查询响应超限或持久化失败会保留旧快照。成功后输出 `snapshot_version` 和 `notification`。远程目录发布是后续步骤，若返回 `publication_failed`，本机修改已经提交。
- `service enable` 和 `service disable` 改变整个组的启用状态。`service remove` 移除该组及受管文件。直接在磁盘编辑了服务目录时，先检查内容再运行 `service reload` 加载整个目录。任何一组无效都会保留原快照。尚未加载的同名文件、外部修改或删除受到保护。
- `service list <GROUP>` 或 `services <GROUP>` 查询本机组。`service list <NODE:ENTRY>` 或 `services <NODE:ENTRY>` 查看远端 TCP 映射。按第一个冒号分割，节点部分使用上述节点引用规则，条目 ID 是远端原始值。
- `service tcp <NODE:ENTRY> <PORT>` 指定本机回环端口，取值 1–65535。末尾用小写 `auto` 恢复端口池自动分配。映射详情包含来源节点、条目 ID、分配端口、模式、状态和最近错误。本机 TCP 服务直接使用上游端口。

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

由包管理器安装时，使用原渠道管理程序文件。详细要求见[升级、迁移与恢复指南](../../docs/deployment/2026-12-24-升级迁移与恢复指南.md)。

## 退出码

下表适用于日常管理命令。

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 2 | 用法错误（未知命令/子命令、缺少/多余参数、服务文件名不是 `.toml`、非法别名/节点引用语法等） |
| 3 | 守护进程未启动（管理端点无人监听） |
| 4 | 管理协议版本不兼容（major 不符或服务端返回 `incompatible_version`） |
| 5 | 管理请求失败（端点解析失败、连接被拒、服务端错误响应、文件读取失败、帧/编解码错误、响应类型不符）、节点引用解析失败（未找到/歧义）与本地别名存储读写/校验错误 |
| 6 | 别名锁忙：等待同 home 其它进程释放 `aliases.lock` 超过 2 秒（未执行写入、未发送请求、未绕锁），可稍后重试同一命令 |

`nexcab update` 单独约定退出码。0 表示成功，1 表示用法或内部错误，2 表示预检拒绝，3 表示切换前受阻，4 表示需要手动恢复。

## 职责与边界

管理操作使用当前用户的本机 IPC 端点。Linux 依赖 `XDG_RUNTIME_DIR`，Windows 使用命名管道。管理帧上限 64 KiB。CLI 不直接访问 SQLite 或 HTTP 网关。离线升级通过校验后的同包 `nexcabd` 独立进程执行。

别名保存在 `NEXCAB_HOME` 或平台默认数据目录下的 `aliases.toml`，它可能与 `nexcabd --home` 指定的目录不同。文件使用 `version = 1` 和 `[aliases]` 表。别名文件无效时，受影响的查询和写入会报错，原件保留。`nodes` 只显示仍有有效关系的节点，本地别名可以指向列表之外的 ID。

写入和非完整 ID 的解析使用 `aliases.lock` 跨进程锁，间隔 10 毫秒尝试，最长等待 2 秒。持锁后重读文件，必要时再查询节点，避免并发错选。写入用同目录临时文件、刷新、同步和原子替换。按完整 ID 查看别名及合并节点列表时只读文件快照，不取写锁。网络文件系统上的锁与断电行为未验证。

## 内部实现与源码地图

| 文件 | 职责 |
| --- | --- |
| [main.rs](src/main.rs) | 解析参数、调用管理客户端、组合和输出结果 |
| [alias.rs](src/alias.rs) | 复用 [nexcab-core](../core/README.md) 的主机名校验，管理别名文件与并发锁 |
| [peer.rs](src/peer.rs) | 汇总节点引用候选，拒绝歧义 |
| [update.rs](src/update.rs) | 检查解包布局、配套程序摘要，启动离线维护进程 |
| [Cargo.toml](Cargo.toml) | 二进制与依赖。管理通信由 [nexcab-client](../client/README.md)、[nexcab-protocol](../protocol/README.md) 和 [nexcab-platform](../platform/README.md) 提供 |

## 测试

运行 `cargo test --locked -p nexcab-cli`。集成测试覆盖[状态](tests/status_cli.rs)、[组网](tests/membership_cli.rs)、[节点和别名](tests/node_cli.rs)、[拨号地址](tests/node_address_cli.rs)、[服务组](tests/service_cli.rs)、[TCP 映射](tests/tcp_mapping_cli.rs)及[离线升级](tests/update_cli.rs)。Unix 管理端点测试不代表 Windows 原生行为。

## 相关文档

- [快速开始](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
