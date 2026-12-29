# nexcab-cli

阶段编号来自[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。

## 职责与边界

`nexcab-cli` 生成按需启动的命令行可执行文件 `nexcab`，负责命令解析、读取服务 TOML 文件、调用本机管理客户端并呈现结果。管理命令通过本机管理 IPC 与常驻进程 `nexcabd` 通信，CLI 的本地持久化为用户 home 下的别名文件 `aliases.toml`。`update` 从已核验并解包的目标版本包调用同包 `nexcabd` 执行离线维护。CLI 本身不访问 SQLite、HTTP 网关或守护进程配置。

当前实现的命令覆盖状态查询、本机服务注册、远端 TCP 映射管理（`service show <NODE:SERVICE>`、`service port <NODE:SERVICE> <PORT|auto>` 与 `service list` 映射行，管理协议 1.0）、节点邀请/加入/移除（`invite`/`join`/`remove`，`link`/`unlink` 保留为兼容别名）、只读节点诊断（`node list`/`node show`：节点在线状态与归类离线原因）、对端拨号地址维护（`node address list|set|clear`，1.0 全集，本地覆盖保存在守护进程 SQLite，不写 CLI home）、以及节点引用的本地名称解析与别名存储（`node alias list|set|remove`）；HTTP 网关监听地址来自 `nexcabd` 启动日志与 `config.toml`，CLI 不提供网关监听配置命令。目录同步/健康查询等能力属于后续任务。

## 主要公开接口与二进制入口

二进制名：`nexcab`；`--version` 输出 `nexcab <软件版本>`，版本字符串与 `status.software_version` 同源于 `nexcab_platform::version_line`（构建渠道派生，默认 dev 显示 `X.Y.Z+dev.<sha12>[.dirty]`，见[版本与发布规则](../../docs/development/2026-12-24-版本与发布规则.md)）。

```text
Usage: nexcab status
       nexcab service add <FILE>
       nexcab service update <FILE>
       nexcab service remove <GROUP>
       nexcab service enable <GROUP>
       nexcab service disable <GROUP>
       nexcab service show <GROUP|NODE:SERVICE>
       nexcab service list
       nexcab service port <NODE:SERVICE> <PORT|auto>
       nexcab reload
       nexcab invite [--mode <mutual|outbound>] [--ttl <SECONDS>]
       nexcab join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
       nexcab remove <PEER> [--direction <outbound|inbound>]
       nexcab node list
       nexcab node show <PEER>
       nexcab node alias list
       nexcab node alias set <PEER> <ALIAS>
       nexcab node alias remove <ALIAS>
       nexcab node address list <PEER>
       nexcab node address set <PEER> <ADDRESS>...
       nexcab node address clear <PEER>
       nexcab update --help
       nexcab --version
       nexcab --help
```

```sh
# Print the CLI version without connecting to the daemon.
cargo run --bin nexcab -- --version

# Query the running daemon over the default local admin endpoint.
cargo run --bin nexcab -- status

# Import a service group from a file whose stem becomes the group id ("web").
cargo run --bin nexcab -- service add services/web.toml

# Replace, remove, enable, disable, show, list, or reload service groups.
cargo run --bin nexcab -- service update services/web.toml
cargo run --bin nexcab -- service show web
cargo run --bin nexcab -- service list
cargo run --bin nexcab -- reload

# Show one remote TCP mapping, then bind it to a fixed port or restore
# pool-driven automatic allocation (management protocol 1.0).
cargo run --bin nexcab -- service show <NODE_ID>:<ENTRY_ID>
cargo run --bin nexcab -- service port <NODE_ID>:<ENTRY_ID> 50001
cargo run --bin nexcab -- service port <NODE_ID>:<ENTRY_ID> auto
```

`service add`/`update` 的 `<FILE>` 必须是文件名以 `.toml` 结尾的 TOML 文件，组 ID 取文件名去掉 `.toml`；CLI 只读取文件内容并发送给守护进程，全部解析、校验、冲突检查与持久化由 `nexcabd` 完成。`service show <GROUP>` 与 `service list` 输出当前快照版本和组/条目字段。输出格式与错误码见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。

常见状态输出：

```text
daemon: running
software_version: <按构建渠道派生的软件版本>
node_id: <64 lowercase hex characters>
schema_version: 1
```

变更类命令输出：

```text
snapshot_version: <n>
notification: enqueued|queue_full|receiver_closed
```

只读节点诊断输出（1.0 全集）：

```text
# nexcab node list，按 node_id 升序，每个有效入网节点一行（空列表输出为空，退出码 0）
node: <64 hex> name=<name|-> state=<online|connecting|offline|unavailable> offline_reason=<reason|->

# nexcab node show <PEER>
node_id: <64 hex>
name: <name|->
state: <online|connecting|offline|unavailable>
offline_reason: <reason|->
```

- 仅列出仍存在至少一条有效（`active`）入网关系的节点；未入网、已撤销或未知节点在 `node show` 返回 `node_not_found`（退出码 5）。
- `<PEER>` 可为完整 node id、短 ID 前缀、显示名或本地别名，解析规则见下节；解析后发送给守护进程的请求始终携带完整 64 位小写 hex node id（管理协议 1.0 为全集且无逐请求 minor 门限，客户端宣告管理协议 1.0），节点协议与授权不变。完整 node id 格式非法时仍由守护进程返回 `invalid_node_request`（退出码 5）。
- 状态取值：`online`（存在 Ready 会话）、`connecting`（拨号/握手进行中）、`offline`（附归类原因）、`unavailable`（该节点尚无已发布连接状态，例如无连接 worker）。`online`/`connecting`/`unavailable` 时 `offline_reason` 恒为 `-`，重连恢复在线后不保留旧原因。
- 归类离线原因：`stopped`、`passive_only`、`no_active_grant`、`missing_address`、`missing_credential`、`dial_failed`、`handshake_failed`、`credential_rejected`、`protocol_incompatible`、`heartbeat_expired`、`session_closed`。
- 输出脱敏：只包含 node id、已有安全显示名、状态与归类原因；不输出关系方向、地址、pin、密钥、令牌或原始错误文本。
- 错误输出按错误码固定（不打印服务端 `message`，保留退出码 5）：`node not found (node_not_found)`、`invalid node request (invalid_node_request)`、`node diagnostics are not supported by the daemon (unsupported_request)`、`node list response exceeds management frame limit (response_too_large)`，其余服务端错误统一 `node diagnostics are unavailable (<code>)`；未启动（3）/版本不兼容（4）沿用既有映射。

对端拨号地址维护输出（1.0 全集）：

```text
# nexcab node address list <PEER>
# nexcab node address set <PEER> <ADDRESS>...
# nexcab node address clear <PEER>
node: <64 位小写 hex>
source: <override|default>
address: <ip:port>        # 0 至多行，按拨号优先顺序；无地址时只输出前两行
```

- `list` 读取有效拨号地址：`source = override` 表示存在本地覆盖（仅使用覆盖列表），`default` 表示无覆盖（先 legacy `[node].peers` 配置地址，再入网记录地址，去重保序）。`set` 以给定地址列表原子替换覆盖（至少 1 项、至多 16 项）；`clear` 删除覆盖并恢复入网记录地址（幂等，无覆盖也成功）。三条命令都要求目标节点当前至少有一条有效入网关系（`node_not_found` 退出码 5）。
- 地址校验由守护进程完成：每项必须是数值 `IP:port`（IPv4 或 `[IPv6]:port`），拒绝端口 0、未指定地址、超长/超限列表；按 `SocketAddr` 标准文本规范化并保序去重。CLI 在解析阶段只要求至少一个地址、非空且无控制字符、不以 `--` 开头（语法错误退出码 2）；非法数值地址由守护进程返回 `invalid_node_request`（退出码 5），不修改旧地址。
- 覆盖只影响拨号目标，不改写入网信息（关系、公钥、pin、grant 与操作元数据）也不改变身份校验凭据；写入失败（校验或存储错误）时旧覆盖在内存与磁盘均保留，重启后覆盖与入网关系保持不变。守护进程读取覆盖状态失败时暂停该对端拨号（不退回默认地址），存储恢复后继续只用已提交覆盖；`clear` 在删除前先解析默认视图，预读失败保留覆盖行、返回固定错误且不刷新连接 worker，仅成功删除后刷新；任何使该对端最后一条有效入网关系失效的路径（本地/远端撤销、恢复状态应用、待处理拒绝、邀请过期、重新入网把 active 降级为 pending）都在同一事务内移除本地覆盖（仅撤销部分方向时保留），清理失败时关系与覆盖一起回滚；撤销后 `node address` 命令返回 `node not found (node_not_found)`，不会留下或在新入网时复活旧覆盖。把地址改指其他节点身份时对端主机密钥校验失败，连接被拒绝（`node show` 显示 `offline credential_rejected`），不会建立 Ready 会话。成功后守护进程触发对端刷新；已 Ready 会话的连接生命周期不在本命令范围（网络切换属于后续任务）。
- `<PEER>` 支持完整 node id、短 ID 前缀、显示名与本地别名（解析规则见下节）；非完整引用会先只读 `node list`（1.0 全集）再发送携带完整 64 位 node id 的地址请求，整个解析与命令执行持有别名锁以保持节点列表与别名映射一致。
- 错误输出同样按错误码固定（丢弃服务端 `message`，退出码 5）：`node not found (node_not_found)`、`invalid node request (invalid_node_request)`、`node address maintenance is not supported by the daemon (unsupported_request)`、`node address response exceeds management frame limit (response_too_large)`，其余服务端错误统一 `node address maintenance is unavailable (<code>)`；未启动（3）/版本不兼容（4）沿用既有映射。

远端 TCP 映射命令（管理协议 1.0）输出：

```text
# nexcab service list：本机服务组输出（格式不变）之后，每条远端映射一行，
# 按 (source_node_id, entry_id) 升序；无映射时不输出任何映射行，
# 组输出与旧版逐字一致
mapping: source_node_id=<64 位小写 hex> entry_id=<id> assigned_port=<port|-> mode=<auto|manual> state=<active|unallocated|conflict> last_error=<code|->

# nexcab service show <NODE_REF>:<ENTRY_ID> 与
# nexcab service port <NODE_REF>:<ENTRY_ID> <PORT|auto> 成功输出
source_node_id: <64 位小写 hex>
entry_id: <id>
assigned_port: <port|->
mode: <auto|manual>
state: <active|unallocated|conflict>
last_error: <code|->
```

- `service list` 依次发送 `service_list` 与 `tcp_mapping_list`；守护进程返回 `unsupported_request`（如重置前的旧守护进程）时按空映射列表处理并保持成功。
- `service show <GROUP>`（参数不含 `:`）行为与输出完全不变；参数含 `:` 时按 `<NODE_REF>:<ENTRY_ID>`（首个 `:` 分割）发送 `tcp_mapping_show`，请求始终携带完整 64 位小写 hex node id 与原始 `entry_id`。
- `service port` 恰为两个参数：`<PORT>` 为 ASCII 十进制 1..=65535（调 `tcp_mapping_set_port`），`auto` 为小写字面量（调 `tcp_mapping_set_auto`）；0、>65535、非数字、大小写不符的 `auto`、缺参/多参/缺 `:` 均为用法错误退出 2，不连接守护进程、不读写别名文件、不回显取值。不提供省略节点的本机形式（组 ID 不含 `:`，与组 `service show` 无歧义）。
- `<NODE_REF>` 复用既有节点引用解析：完整 64 位小写 hex 直接使用（不取别名锁、不查 `node list`）；其他引用在 `aliases.lock` 一致快照规则下按别名/显示名/短 ID 解析；未找到/歧义沿用 `peer not found`/`ambiguous peer reference` 与退出码 5；别名锁忙退出 6。
- 错误输出按错误码固定（丢弃服务端 `message`，形如 `nexcab: <标签> (<错误码>)`，退出码 5）：`invalid_tcp_request` → `invalid tcp request`；`tcp_target_not_found` → `tcp mapping not found`；`tcp_target_not_tcp_port` → `target is not a remote tcp_port mapping`；`tcp_port_conflict` → `tcp port is already assigned`；`tcp_port_unavailable` → `tcp port is unavailable`；`tcp_pool_exhausted` → `tcp port pool is exhausted`；`unsupported_request` → `tcp port management is not supported by the daemon`；`response_too_large` → `tcp mapping response exceeds management frame limit`；其余服务端错误统一 `tcp port management is unavailable (<code>)`；未启动（3）/版本不兼容（4）沿用既有映射。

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

也可以从其他目录通过包内 CLI 的路径调用，相对路径参数以当前工作目录为基准。`--prefix` 与 `--home` 指向原安装和数据目录。CLI 校验同包程序后，转交参数并保留维护进程的输出和退出码。`--status`、`--recover`、`--restore-backup` 及服务选项的适用条件见[升级、迁移与恢复指南](../../docs/deployment/2026-12-24-升级迁移与恢复指南.md)。

独立安装使用目标包的 `nexcab update`。原有 `upgrade.sh` 和 `upgrade.ps1` 可以接收相同参数并转发。由包管理器安装时，使用原渠道管理程序文件。安装来源不明时先确认来源。

## 邀请、加入与移除

```text
nexcab invite [--mode <mutual|outbound>] [--ttl <SECONDS>]
nexcab join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
nexcab remove <PEER> [--direction <outbound|inbound>]
```

- `invite` 省略 `--mode` 时默认 `mutual`（双向各一条关系），省略 `--ttl` 时 600 秒；`--ttl` 只接受 1..=3600 的整数，越界或非整数按用法错误退出 2，不连接守护进程。输出仍为 `token`/`mode`/`expires_at`/`issuer` 四行，token 是 bearer secret。
- `join` 以一次性邀请 token 与固定 pin 加入对端；`remove` 撤销一个或双向关系。输出格式与既有 `invite`/`link`/`unlink` 相同：`join` 打印 `operation_id`/`mode`/`state` 与逐边 `grant:`，`remove` 打印逐行 `relation:`。
- 兼容别名：`link` 等价于 `join`，`unlink` 等价于 `remove`（同一解析、请求、输出与退出码），历史脚本无需修改；帮助文本以简化命令为主并注明别名。
- 连接前语法校验（均为用法错误退出 2，不连接守护进程）：地址非空且不含空白与控制字符；token 为 1..=8192 字节且不含空白与控制字符；pin 以 `SHA256:` 开头、总长 ≤256 字节且不含控制字符。数值 `IP:port`、pin 是否匹配、邀请是否过期/重复/已撤销由守护进程判定。
- 单值选项不得重复：`invite --mode`/`--ttl`、`join --token`/`--pin`、`remove --direction`（含 `link`/`unlink` 别名）出现第二次即按用法错误退出 2，无论重复值相同还是冲突（例如 `invite --mode outbound --mode mutual` 不会把单向邀请扩大为双向，`remove <PEER> --direction inbound --direction outbound` 不会反转方向）；不建立连接、不发送请求、不写别名文件，错误文本只报选项名不回显取值。
- 错误输出脱敏：`invite`/`join`/`remove`（含兼容别名）按错误码输出固定文本并丢弃服务端 `message`，避免原始传输/存储诊断或 token 进入终端：`node_conflict` → `node enrollment conflict`；`node_expired` → `invitation or operation expired`；`node_token_invalid` → `invitation token is invalid`；`node_identity_mismatch` → `node identity mismatch`；`node_not_found` → `node not found`；`node_network` → `node network is unavailable`；`invalid_node_request` → `invalid node request`；`unsupported_request` → `node enrollment is not supported by the daemon`；`response_too_large` → `node enrollment response exceeds management frame limit`；其余服务端错误统一 `node enrollment is unavailable (<code>)`；未启动（3）/版本不兼容（4）沿用既有映射。输出形如 `nexcab: <label> (<code>)`，退出码 5。
- 用法错误不回显参数值：未知选项、重复选项或多余位置参数只输出固定文本（如 `unknown join argument`、`join accepts exactly one address`、`join --token may be given only once`），不打印误输入的 token/pin/地址。
- 目标歧义零变更：`remove`/`unlink` 的 `<PEER>` 与 `node show` 使用同一解析；未找到或匹配多个节点时输出 `nexcab: peer not found: <PEER>` 或 `nexcab: ambiguous peer reference "<PEER>": matches <id>, <id>...`（退出码 5），不发送 `unlink` 请求、不改写别名文件。
- 并发重复加入：同一邀请的并发 `join` 由守护进程 `NodeManager::link` 的单飞门串行化；一个请求提交后其余请求得到 `node enrollment conflict (node_conflict)`（退出码 5），申请端只保留一条操作记录、签发端只绑定一个申请者，不重复授权。

## 节点引用解析与本地别名

接收 `<PEER>` 的命令（`node show`、`remove`/`unlink`、`node alias set`、`node address list|set|clear`）在本地解析引用，解析结果与输出格式如下：

```text
# nexcab node alias list（按 alias 升序；空存储输出为空，退出码 0）
alias: <alias> node_id: <64 hex>

# nexcab node alias set <PEER> <ALIAS>（重复设置同一映射幂等，不改写文件）
alias: <alias> node_id: <64 hex>

# nexcab node alias remove <ALIAS>
alias removed: <alias>
```

解析规则：

- 完整 node id：64 位小写 hex，直接使用且优先于名称与别名；不请求 `node list`，因此 `unlink <完整 id>` 不依赖守护进程的节点诊断能力。
- 短 ID：4 至 63 位小写 hex 前缀。只在 `node list` 返回的当前有效入网节点中按 `node_id` 前缀匹配；少于 4 位不作前缀匹配（仍可匹配显示名或别名），大写 hex 不作前缀匹配。
- 显示名：精确匹配 `node list` 的 `name` 字段（复用守护进程已有的节点显示名/配置名称，不新增名称字段或写入）。
- 本地别名：读取 `<home>/aliases.toml` 中 `alias -> node_id` 映射。别名目标不要求在 `node list` 当前结果中（仍须为完整 node id），目标不存在或无有效关系时由守护进程按既有错误返回。
- 以上来源（别名、显示名、短 ID 前缀）取并集后必须恰好对应一个节点：0 个匹配输出 `nexcab: peer not found: <PEER>`（退出码 5）；多个不同节点匹配输出 `nexcab: ambiguous peer reference "<PEER>": matches <id>, <id>...`（按完整 node id 升序，退出码 5）。两者都不发送任何变更请求、不修改别名文件，无副作用。重名（多个节点同显示名）、短 ID 前缀冲突、别名与另一节点短 ID 或显示名同值均拒绝；若所有匹配都指向同一节点（如别名与自身短 ID 同值）则解析为该节点。
- 非完整 id 引用需要只读 `node list`（1.0 全集）；重置前的旧守护进程返回 `unsupported_request` 时 `node show`/`unlink` 输出 `nexcab: node diagnostics are not supported by the daemon (unsupported_request)`，`node address` 输出 `nexcab: node address maintenance is not supported by the daemon (unsupported_request)`（均退出码 5），不发送变更请求。解析期间 CLI 先取得 `<home>/aliases.lock` 独占锁，再读取别名映射并发起该 `node list` 查询，使节点列表快照与别名映射始终对应同一状态：别名写者不能在这两者之间提交，也不会用旧节点列表拼接新别名映射而误选节点。
- 信任始终绑定完整身份：别名、显示名与短 ID 只用于本地定位，发往守护进程的 `node_show`/`unlink`/`node_address_*` 请求始终携带解析后的完整 64 位 node id；`link --pin` 指纹校验、授权判断与拨号凭据（入网绑定公钥/pin）不因地址修改改变。
- 引用语法在解析参数时校验（非空、最多 255 字符、不含控制字符），非法按用法错误退出 2；`<ALIAS>` 须为 1 至 64 个 ASCII 字母、数字、`-`、`_` 或 `.`，且不得是 64 位小写 hex（否则用法错误退出 2）。

本地别名存储：

- 路径：`<home>/aliases.toml`，`<home>` 按 `NEXCAB_HOME` 或平台默认 `~/.nexcab` 解析。别名命令不接受 `--home` 参数。home 目录不得对 group/other 可写；别名文件为普通文件（拒绝符号链接/目录），Unix 下写入权限 `0600`。
- 格式：`version = 1` 与 `[aliases]` 表中 `"<alias>" = "<64 位小写 hex node id>"`；一个节点至多一个别名，一个别名至多指向一个节点。未知顶层键、错误版本、非法别名/节点 id、同一节点多个别名均按无效文件拒绝（退出码 5），且不会覆盖原文件。
- 写入：在 home 目录创建唯一临时文件，`flush`+`sync_all` 后 `rename` 覆盖目标（Unix 另做尽力目录同步，不保证断电原子性）；任一步失败删除临时文件并保留原文件内容与旧映射。
- 并发与一致性：`node alias set`、`node alias remove` 以及任何非完整 `<PEER>` 的解析（`node show`、`unlink`）在 `<home>/aliases.lock` 上取操作系统独占文件锁（Unix `flock(LOCK_EX)`，Windows `LockFileEx`）。持锁期间 `set`/`remove` 重新读取最新 `aliases.toml`，在该最新映射上判定冲突或删除目标并原子保存；非完整引用解析在锁内完成“读取别名映射 → 连接守护进程请求只读 `node list` → 合并候选解析 →（若为 `unlink`/`node show` 则发送对应请求 / 若为 `alias set` 则复核冲突并保存）”，期间别名写者无法提交，节点列表与别名映射不会来自两个快照，歧义或未找到时不发送 `node_show`/`unlink` 请求、不修改别名文件。完整 node id 路径不取锁、不查询 `node list`。锁由操作系统在进程退出或异常终止时自动释放，不需要也不删除陈旧锁文件（`aliases.lock` 保留在 home 中）；查询失败或存储错误在返回时释放锁。同名异节点并发只一方成功且落盘与胜者一致，不同别名并发互不丢更新，删除不会被并发旧快照复活。
- 有界等待与忙退出：竞争取锁采用 `LOCK_NB`/`LOCKFILE_FAIL_IMMEDIATELY` 轮询（间隔 10 ms），最长等待 `ALIAS_LOCK_WAIT = 2 s`（正常本地别名写为毫秒级，锁内最多一次本地管理 IPC 查询，2 秒为慢机/慢响应留余量且保证等待有界）。每次重试前都检查截止，取锁成功后再次检查：若等待期间被挂起/调度延迟跨过截止（即使醒来时锁已空闲），不允许继续执行；重试成功但已过期时立即释放刚取得的锁并按忙失败。超时输出 `nexcab: alias lock is busy at <path>: another process held it for <n> ms; retry the command`，以**退出码 6** 退出；此时不绕过锁、不解除其它进程的锁、不读写 `aliases.toml`、不连接/查询守护进程或发送 `node_show`/`unlink` 请求，稍后重试同一命令即可（持锁命令结束或异常退出后锁自动释放）。文件系统/权限失败、目录或符号链接占用锁路径等系统错误按失败即时返回**退出码 5**（非 6、不含 busy 提示），与锁竞争区分。
- `node alias list` 读取别名文件时不加锁（只读 `rename` 原子快照）；`node show`/`unlink` 的完整 node id 路径不访问别名文件。
- `node alias list`、`node alias remove <ALIAS>` 只操作本地文件，不连接守护进程；`node alias remove` 对不存在别名输出 `nexcab: alias not found: <ALIAS>`（退出码 5）。`node alias set <PEER> <ALIAS>`：完整 node id 时不连接守护进程（仍取锁做读改写）；非完整 id 在锁内连接并查询 `node list`；别名已指向另一节点输出冲突错误（退出码 5）且不改动存储；为同一节点设置新别名会原子替换该节点旧别名。

## 退出码

以下为管理命令的退出码。离线 `update` 使用[升级工具的退出码](../../docs/deployment/2026-12-24-升级迁移与恢复指南.md#退出码)。

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 2 | 用法错误（未知命令/子命令、缺少/多余参数、服务文件名不是 `.toml`、非法别名/节点引用语法等） |
| 3 | 守护进程未启动（管理端点无人监听） |
| 4 | 管理协议版本不兼容（major 不符或服务端返回 `incompatible_version`） |
| 5 | 管理请求失败（端点解析失败、连接被拒、服务端错误响应、文件读取失败、帧/编解码错误、响应类型不符）、节点引用解析失败（未找到/歧义）与本地别名存储读写/校验错误 |
| 6 | 别名锁忙：等待同 home 其它进程释放 `aliases.lock` 超过 2 秒（未执行写入、未发送请求、未绕锁），可稍后重试同一命令 |

## 内部实现与源码地图

| 文件 | 职责 |
|---|---|
| [`src/main.rs`](src/main.rs) | 命令解析（`parse_args`/`parse_service_args`/`parse_service_port_args`/`parse_service_port_arg`/`parse_node_args`/`parse_node_address_args`/`parse_node_alias_args`/`parse_invite_args`/`parse_join_args`/`parse_remove_args`）、`main` 版本/帮助/用法映射、`connect` 解析默认用户管理端点、`run_command` 分派命令、`run_with_resolved_peer`/`resolve_reference_locked`/`run_node_show`/`run_unlink`/`run_node_address_*`/`run_alias_*`/`run_service_show`/`run_service_port` 锁内一致解析与命令、`run_service_file`、`print_*` 输出（含 `print_tcp_mapping`/`print_tcp_mapping_line`）、`report_*_error` 退出码映射（含 `report_enrollment_error` 邀请/加入/移除固定文本映射与 `report_tcp_mapping_error` TCP 映射固定文本映射） |
| [`src/alias.rs`](src/alias.rs) | 本地别名存储：`AliasStore` 加载/校验/序列化、原子写入、别名与节点单射约束、`NEXCAB_HOME`/默认 home 路径解析；`AliasLock` 跨进程独占锁（Unix `flock`、Windows `LockFileEx`）；含格式、权限、写入失败保留旧值、锁排他与持锁进程被强杀后恢复单测 |
| [`src/peer.rs`](src/peer.rs) | 节点引用解析：完整 node id 优先、短 ID 前缀、显示名与别名合并为候选集合，未找到/歧义拒绝；含解析矩阵单测 |
| [`src/update.rs`](src/update.rs) | 离线升级帮助、解包布局与同包 CLI/daemon 摘要校验、启动原生维护进程 |
| [`tests/update_cli.rs`](tests/update_cli.rs) | Linux 上启动真实 CLI，使用隔离夹具验证帮助、路径拒绝、参数边界、JSON 输出和退出码转发 |
| [`tests/status_cli.rs`](tests/status_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：真实 `AdminServer` 状态往返；用 `UnixListener` 模拟协议响应/断连；无服务或端点不可用（无监听、残留 socket、缺 `XDG_RUNTIME_DIR`）；纯参数/帮助/版本输出 |
| [`tests/node_address_cli.rs`](tests/node_address_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：`node address list|set|clear` 输出与请求编码（含 IPv6/保序/空地址列表、请求协议 1.0 minor 0）、完整 id/别名/显示名/短 ID 解析后发送完整 node id、用法错误退出码 2 且不连接、未启动退出码 3、固定错误文本（丢弃服务端原始 message，含 `unsupported_request`/`node_not_found`/`invalid_node_request`/`response_too_large`/`internal`） |
| [`tests/membership_cli.rs`](tests/membership_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：`invite` 默认 mutual 与 600 秒、仅 `--ttl`/显式 `--mode`、越界 ttl 退出 2 不连接；`join`/`remove` 与 `link`/`unlink` 别名发送同一请求并输出；单值选项重复（同值、冲突值、逆序、含别名）退出 2 不连接、不写别名文件、不回显参数值；各错误码映射为固定文本且丢弃含 token/SQLite 错误的服务端 `message`；`remove` 按显示名解析为完整 node id；歧义引用不发送 `unlink`、不写别名文件；帮助文本列出简化命令与别名 |
| [`tests/node_cli.rs`](tests/node_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：模拟管理响应覆盖 `invite`/`link`/`unlink` 与 `node list`/`node show` 的输出、空列表、`node_not_found`/旧 daemon 拒绝的退出码 5 与用法错误退出码 2；节点引用按显示名/短 ID/别名解析为完整 node id、歧义（含 `unlink`）拒绝且不发送变更请求、别名跨进程持久化/改名/删除/冲突/写入失败保留旧值/损坏文件不覆盖；双进程并发同名异节点仅一方成功且落盘一致、不同别名不丢更新、删除不被旧快照复活、持锁等待后按最新映射复核引用与冲突；可控门控服务端验证 `alias set`/`node show`/`unlink` 先取锁再查询节点列表、等待期间写者提交后按同快照拒绝跨快照误选且保留 `prod`、不生成 `new`、不发送 `NodeShow`/`Unlink`、查询失败释放锁使等待写者继续；服务端不回包时等待者约 2 秒有界退出 6（无落盘、无守护进程连接/请求）、释放后重试成功、短等待继续成功、系统错误即时退出 5 而非 6；等待者被 `SIGSTOP` 挂起跨过截止后恢复（锁已空闲）仍退出 6、无落盘、非完整引用无 IPC、立即重试成功；`lock_with_deadline` 单测覆盖过期重试取锁成功时释放锁 |
| [`tests/service_cli.rs`](tests/service_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：真实 `AdminServer` + `ServiceRegistry`（服务 CRUD/reload、`response_too_large`/`reload_required`、超长错误回退）；`service list` 服务端断言匹配 `service_list` 与 `tcp_mapping_list` 两次请求，无映射时输出与旧版逐字一致；纯参数/用法错误且不连接服务端 |
| [`tests/tcp_mapping_cli.rs`](tests/tcp_mapping_cli.rs) | Unix 集成测试（均启动 `nexcab` 子进程）：命令行解析与用法错误退出 2 不连接、`service list` 映射输出与排序、`service show` 组/映射两种形态、`service port` 设置与 auto 请求体与输出、完整 id 不查 `node list`、别名/显示名/短 ID 解析后发送完整 id、歧义/未找到不发送请求、固定错误文本与丢弃服务端 message、`unsupported_request`、未启动/版本不兼容、别名锁忙退出 6 |
| [`Cargo.toml`](Cargo.toml) | 二进制目标 `nexcab`；依赖 `nexcab-client`、`nexcab-platform`、`nexcab-protocol`、`toml_edit 0.25.22`（`parse`+`display`），Unix 目标依赖 `libc 0.2`（`flock`），Windows 目标依赖 `windows-sys 0.101.0`（`LockFileEx`）；开发依赖 `nexcab-daemon`、`tempfile 3.27` |

实现细节：

- 命令解析基于 `OsString`；`service add/update` 在建立任何连接前先校验文件后缀与 UTF-8 文件名；节点引用语法与别名语法同样在解析阶段校验。
- Windows 服务包装器通过配套 CLI 的私有就绪入口查询本次启动的守护进程。探针在发送状态请求前核对同一条管理连接的服务端 PID，以退出码报告结果。
- 连接前先通过 `AdminEndpoint::default_for_user()` 解析当前用户管理端点（Linux `$XDG_RUNTIME_DIR/nexcab/admin.sock`，Windows `\\.\pipe\nexcab-admin-<USERNAME>`）；管理命令不接受自定义端点或 `--home` 参数。`node alias list`/`remove` 以及完整 node id 的 `node alias set` 不建立连接。非完整引用解析先取本地别名锁再连接与查询，等待锁期间不占用管理端点连接（避免守护进程串行接受连接时被空连接阻塞）；因此别名 home 不可用时可能在守护进程未启动错误之前返回别名存储错误（退出码 5）。
- `service add/update` 读取文件失败归类为退出码 5 并在 stderr 输出 `admin request failed: failed to read service file ...`。
- 错误输出统一以 `nexcab:` 开头；用法错误同时打印 USAGE 到 stderr。
- 管理输出采用文本。服务字段顺序固定为 `snapshot_version` 后接组/条目行；`service list` 按快照排序（group_id、entry_id 升序）；`node list` 按 node_id 升序，`node show` 固定四行。

## 上下游依赖关系

- **依赖**：`nexcab-client`（`AdminClient`、`AdminError`）、`nexcab-platform`（`AdminEndpoint`、`IpcError`、`HomeLayout`、`ensure_directory`）、`nexcab-protocol`（`DaemonStatus`、服务与节点视图类型）、`toml_edit 0.25.22`（解析别名 TOML，feature `parse`+`display`，与 `nexcabd` 配置解析同库同版本）、`serde_json`、`sha2` 和 `hex`（离线包内清单和摘要校验）、Unix `libc 0.2`（`flock`）、Windows `windows-sys 0.101.0`（`LockFileEx`/`OVERLAPPED`，feature `Win32_Foundation`、`Win32_Storage_FileSystem`、`Win32_System_IO`，与 `nexcab-platform` 同版本）。开发依赖 `nexcab-daemon` 与 `tempfile`。
- **上游调用方**：无（可执行文件，由用户或真实进程测试 `crates/daemon/tests/gateway_daemon_e2e.rs` 等调用）。
- **不依赖**：`nexcab-gateway`、`nexcab-transport`、`nexcab-core`（生产依赖中均不包含）。CLI 不直接调用网关 HTTP 数据面，也不管理常驻 `nexcabd` 的生命周期。

## 已实现功能

- `--version`（输出 `nexcab <软件版本>`，与构建渠道派生同源）与 `--help`/`-h`。
- `update` 提供已核验、已解包目标版本的离线升级入口。
- `status` 查询守护进程状态四行输出；`invite` 输出 token/mode/expires_at/issuer；`join`（别名 `link`）输出 operation_id/mode/state 与逐边 grant；`remove`（别名 `unlink`）逐行输出被撤销 relation；`node list`/`node show` 输出只读节点诊断（node id、已有安全名称、在线状态与归类离线原因），错误按错误码固定输出、不回显服务端消息。
- `node address list|set|clear` 列出、替换和清除对端拨号地址覆盖（1.0 全集），输出 `node`/`source`/`address` 行；错误按错误码固定，退出码沿用 0/2/3/4/5/6；
- `service show <GROUP|NODE:SERVICE>`、`service list` 远端映射行与 `service port <NODE:SERVICE> <PORT|auto>`（管理协议 1.0）：映射六行/单行输出、节点引用解析复用既有规则（完整 id 不取别名锁/不查 `node list`）、错误按错误码固定并丢弃服务端消息；`service list` 的映射查询对 `unsupported_request`（如重置前的旧守护进程）按空列表处理；
- `node show`/`unlink`/`node alias set`/`node address ...` 的 `<PEER>` 支持完整 node id、短 ID 前缀、显示名与本地别名，歧义或未找到拒绝且无副作用；`node alias list|set|remove` 持久化到 `<home>/aliases.toml`，原子替换，失败保留旧值；`set`/`remove` 与非完整引用解析通过 `<home>/aliases.lock` 跨进程独占锁串行化，并在锁内读取同一份 `aliases.toml` 与 `node list` 快照后再解析、复核冲突、保存或发送请求；取锁等待有界（2 秒），忙时退出码 6 并可重试，不绕锁。
- `service add|update|remove|enable|disable|show|list` 与 `reload` 全部管理命令。
- 文件读取、组 ID 从 `.toml` 文件名推导、TOML 内容经管理帧发送。
- 成功/用法/未启动/版本不兼容/请求失败五类退出码映射与 stderr 诊断。

## 部分实现 / 原型 / 未实现项

- 本机管理接口不提供 `nexcab init`、身份显示、`hello` 原始状态、目录查询（除服务列表视图外）、健康检查（CAB-013）或网关监听配置命令。远端 TCP 映射命令已实现（管理协议 1.0）：`service show`/`service port`/`service list` 映射行；本机 `tcp_port` 条目的端口由守护进程自动分配，CLI 不提供本机映射命令。节点诊断/撤销不提供节点增删改，也不修改节点显示名（显示名只读取 `node list` 已有字段）。拨号地址命令只接受数值 `IP:port`，不支持域名/DNS 解析或自动发现；只允许修改当前有有效入网关系的对端；不提供清除全部覆盖的批量命令。
- 显示名与短 ID 前缀只在当前有效入网节点（`node list` 结果）内解析；别名可指向任意完整 node id，由守护进程按既有规则返回 `node_not_found`。本地解析不校验集群内名称唯一性，只在解析时对重名/冲突拒绝；别名仅存于本机本用户 home，不同机或不同 home 不共享。非完整引用解析需要可解析的 home（`NEXCAB_HOME` 或平台默认）与可写私有 home 目录来创建/使用锁文件。
- 管理命令使用当前用户默认管理端点（测试通过设置 `XDG_RUNTIME_DIR` 控制端点）；别名文件位置由 `NEXCAB_HOME` 或平台默认 home 决定，可能与 `nexcabd --home` 指向的目录不同。
- CLI 不提供交互式 shell 或批量导入命令。

## 测试

`cargo test --locked -p nexcab-cli`

## 已知限制

- 依赖默认用户管理端点；`XDG_RUNTIME_DIR` 缺失时 `nexcab status` 以退出码 5 报端点解析失败（不是退出码 3）。
- 服务 TOML 通过单个 64 KiB 管理帧传输；超大文件会因帧上限或服务端校验失败（输出可能为 `response_too_large` 等错误码）。
- 服务文件路径必须是 UTF-8 文件名且以 `.toml` 结尾；否则直接按用法错误退出 2，不连接守护进程。
- 未提供重试/超时选项；连接/读写阻塞行为由平台 IPC 决定。
- 不读取或管理守护进程日志/配置文件；不启动或停止 `nexcabd`。
- 别名文件不保证断电原子性（临时文件 + `flush`+`sync_all` 后 `rename`，Unix 目录同步尽力而为、Windows 无目录同步）。并发写与非完整引用解析由 `aliases.lock` 的本机文件锁串行化；锁仅对同一 home 所在的本机文件系统生效，网络文件系统/跨主机的锁语义未验证。非完整引用解析在锁内查询 `node list`，守护进程响应慢或挂起会阻塞持锁进程自身（CLI 未提供 IPC 超时选项，沿用平台 IPC 阻塞行为）；同 home 的其它别名写/非完整解析最长等待 2 秒后以退出码 6 有界失败并可重试，不会无限等待也不会绕锁执行。`node alias list` 与完整 node id 路径不加锁（`list` 依赖原子 `rename` 读到完整旧/新快照）。
- Windows 真机未验证（留阶段验收）；`LockFileEx` 路径已通过 `cargo check --bin nexcab --target x86_64-pc-windows-gnu` 与 `x86_64-pc-windows-msvc`，但锁、别名与地址命令的原生运行未验证；Unix 集成测试覆盖的别名与解析矩阵在 Windows 使用同一源码路径但需原生复核；TCP 映射命令的 Unix 集成测试（`tests/tcp_mapping_cli.rs`）同样未在 Windows 原生运行验证。

## 相关文档

- [快速开始](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
