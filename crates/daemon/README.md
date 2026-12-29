# nexcab-daemon

阶段编号来自[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。

> 注：验收矩阵中的 **H1、H2 是用例编号，不是 HTTP/2 协议**；本 crate 承载的网关仅支持 HTTP/1.0 与 HTTP/1.1，HTTP/2.0 请求返回 505。

## 职责与边界

`nexcab-daemon` 生成唯一常驻进程 `nexcabd`，并暴露 daemon 库供进程测试与嵌入调用使用。它负责组装并管理：

- **本机运行时**：home 目录解析与私有目录布局、`config.toml` 模板创建与解析（`[daemon]` 六项 `name`/`port`/`listen`/`mode`/`gateway`/`tcp_pool`；原 legacy `[gateway]` 表已剔除并作为未知表忽略，legacy `[node] listen`/`mode`/`peers` 保持兼容）、append-only 日志与 PEM 脱敏、本机身份（Ed25519 `identity/node_key`）加载/首次创建、SQLite 打开与识别（完整 v1 单步建库，`SCHEMA_VERSION = 1`、`APPLICATION_ID` 识别，12 表：`local_identity` + `directory_snapshots` + `peers/relations/invites/enrollment_operations/grant_tombstones` + `local_directory_publications/remote_directory_watermarks/remote_directory_projections` + `peer_dial_addresses` + `tcp_mappings`）、服务配置加载与通知队列、受限 SSH 入网监听（新 schema 默认端口 `5022`、`listen = []` 监听全 IPv4/IPv6 独立双栈套接字且 IPv6-only；legacy 默认回环临时端口）与节点邀请/入网/有向关系管理；
- **节点会话协商（CAB-010）**：在节点 SSH 监听（`[daemon]` 的 `port`/`listen`，legacy `[node] listen`）上把认证成功的 Ready 会话交给会话 dispatcher：控制流 `hello` 双向交换并校验 `hello.node_id` 等于认证 key 指纹、Major/Minor 与能力协商（主版本协商；`session.ready` 主版本必须为 1，否则按 `UnsupportedProtocolVersion` 关闭会话，1.0 基线接受）、双方 `session.ready` 一致才 Ready、`hello`+`session.ready` 总限时 10 秒、本地 generation 递增、`session.heartbeat` 正例校验并按代际过滤重复/乱序后分发、业务流按首个 `service.invoke` 或 `tcp.open` 帧分类（准入与调用应答见 `invoke` 模块）；双端（`accept`/`dial`）均按 SSH 包序只关闭对端 `session.ready` 之前打开的违规流，Ready 后立即打开的合法流保留在队列照常分类；
- **对端连接状态机（CAB-011）**：节点监听运行时的 `peer::PeerManager` 按 peer 维护单一 worker 与单一重试任务：`[daemon].mode` 默认 `active`（支持 `passive`：仅监听，不拨号；legacy `[node].mode` 默认 `passive`），`active` 时有活跃关系即按地址列表拨号并用绑定公钥或 `SHA256:` 指纹校验对端；拨号地址每轮重读：存在本地覆盖记录（`peer_dial_addresses`，经管理面协议 1.0 全集的 `node_address_set` 写入）时仅使用覆盖列表；读取覆盖失败（存储临时不可用）时暂停拨号（空地址列表，离线 `missing_address`），不退回默认地址；存储恢复后仍只使用已提交覆盖，确认无覆盖行才使用默认地址；否则先 legacy `[node.peers]` 配置地址再追加入网记录持久地址（applicant 已提交入网结果元数据 / issuer `peers` 行；新 schema 配置不提供 `node.peers`；配置地址不授予信任，无活跃关系即拒绝拨号，缺地址/凭据/活跃关系显示明确离线原因）；发布 `ready` 后每 30 秒发送 `session.heartbeat`，重复/乱序/旧代际心跳不刷新 90 秒 TTL，过期关闭失活会话、置 offline 并退避重连；退避 1/2/4/8/16/30 秒（+0～20% 抖动，截断 30 秒，逐次轮换地址），并发请求合并为单一重试任务；双 active 时以 node_id 字典序较小端发起的会话为准，同向重复保留已 Ready 会话，旧代际事件与已退役驱动事件不生效；每个 Ready 代际记录建立时的有效拨号地址列表（本端拨号取该次拨号启动时的列表快照，入站会话取当前评估列表，不会把新列表记到旧连接上），列表变化（如 `node_address_set`/`node_address_clear` 提交后经 `refresh_peer` 重读）即关闭旧会话并立即按新列表重新拨号，换址前的旧会话不再可用；在途拨号/握手含对端入站已 Ready 后仍在进行的本端拨号：目标地址已移出列表的在途拨号在每次评估时先退役，新的拨号尝试取代仍在途的旧拨号（不再因旧驱动存在而跳过），被取代/退役驱动的迟到 Ready、失败与会话关闭事件一律忽略且不影响退避或重试；停止与撤销最后一条边取消拨号/退避/握手并在预算内 join，停止后迟到会话一律关闭；
- **远程服务目录同步（CAB-012）**：`directory_sync::DirectorySyncCoordinator` 与 v3 持久表。owner 只发布启用且 effective visibility 为 `shared` 的本机服务（不含私有服务与上游地址），为共享内容维护持久单调版本 `1..=i64::MAX` 与规范化内容摘要（版本与 content 相同不递增，健康/状态不参与输入，空目录保留版本），先持久化后发布；启动时在管理端点/网关绑定成功后从当前 TOML 重建发布并总是分配并先持久化比上次更高的版本（关闭文件已提交但未发布窗口）；对 SQLite 锁竞争（`SQLITE_BUSY`/`SQLITE_LOCKED`）在 `STARTUP_PUBLICATION_TIMEOUT`（5s，约 5ms 间隔）内有界重试，每次尝试独立获取并释放协调器状态锁、等待期间不持锁，并发读取保持响应，首次锁竞争经日志 sink 写入一行诊断 `startup directory publication contended, bounded retry engaged: ...`（每次启动至多一行），成功恰好持久化一次更高版本（重试不多次推进版本）；非竞争错误（版本耗尽、触发器 ABORT 等）立即失败不重试；竞争超时或非竞争失败使启动失败并清理管理端点/网关/节点监听/映射监听，持久版本不倒退；等待中观察到停止走既有启动取消路径；首发布成功前远端目录拉取返回发布不可用；运行期无变化/健康变化不递增；consumer 按来源分别保存水位（最高版本 + 摘要）与可见投影，断线仅置 offline 并保留水位与投影用于离线展示但不可路由，当前代际全量响应即使等版同内容也确认 synced 解除 offline；`apply_snapshot` 在同一 coordinator 锁与同一 SQLite 事务中校验 Ready 代际、认证来源 node_id、有效 outbound grant 与版本水位后更新投影，旧代际或撤销后的迟到响应不触盘，等版异内容为协议错误，推送旧版忽略，重连全量响应低于持久水位判 owner 版本倒退并阻断路由，空快照删除投影但保留水位；`revoke_outbound` 删除可见投影保留水位，重新授权后同版同内容需通过新 grant 与当前代际原子检查才可重建；`serve_directory_sync` 仅对本机有活跃 inbound 且 grant 匹配的 peer 返回本机发布快照并绑定同一 `grant_id`；服务变更/重载由管理面在提交后重发（运行期同内容不重复版本），若发布失败则管理面返回 `publication_failed` 而非 `service_changed`：本机文件/快照已提交，但远端目录发布不可用（拒绝 `directory.sync` 与推送旧发布），直到后续重试发布成功才恢复，且版本不倒退；`unlink` 撤销 outbound 时同步清投影；PeerManager 在每个 Ready 代际拉取全量快照并在同一流上响应授权的 `directory.sync`。重连全量响应版本低于持久水位时判定 owner 版本倒退（数据恢复）：保留水位与投影、标记 `RollbackBlocked` 不可路由、不自动清水位，并经 peer 日志 sink 写入脱敏诊断 `peer <id> directory_version_rollback local_watermark=<n> received=<n> action=manual_recovery_required cached_projection=offline_unroutable`（无 grant/token/上游/服务详情），恢复步骤见[远程目录版本倒退诊断与恢复](../../docs/deployment/2026-12-17-远程目录版本倒退诊断与恢复.md)；同代乱序旧推送按 `Stale` 忽略且不产生该诊断。仅本机 shared 发布、不转发远端投影，同名服务按来源 node_id 隔离；本机 HTTP `/api/directory/{node_ref}` 仍保留给后续网关任务，本任务不暴露远程目录 HTTP 入口；
- **服务健康展示与报告（CAB-013）**：`health::HealthCoordinator` 维护仅展示的内存健康视图（不持久化、不影响目录版本/路由/授权/节点 TTL），键按 `(peer, entry_id)` 保存 `directory_version`、`generation`、`status`、`last_status`、`observed_at_ms`、`report_seq`；`apply_report_at` 先校验报告形状/来源 node_id/有效 outbound grant（与当前目录投影版本），Ready 代际不符返回 `GenerationMismatch`/`NotReady`，旧目录版本返回 `StaleVersion` 忽略，高于当前版本返回 `FutureVersion` 且不覆盖健康（`peer` 随即触发授权全量目录拉取），同代际同版本 `report_seq` 必须严格递增（重复/乱序返回 `Replay` 且不刷新接收时间），未知 entry 仅计数忽略不加入视图；活跃 grant 变化与目录投影版本变化均清空旧视图与序号（删除条目立即消失），读取视图先以当前活跃 outbound grant 精确匹配缓存绑定的 grant 与当前投影版本，不匹配即清空并返回空（无显式撤销通知、换授权后首份新报告到达之前的旧缓存均不暴露）；授权查询或投影读取/解码错误只隐藏读取（单条/列表返回空）而不清缓存视图与反重放水位，仅已确认的撤销/换 grant/目录版本变更/新会话才重置对应水位，恢复后同序/低序报告仍 `Replay` 且不刷新 TTL，管理面 `unlink` 同步调用 `revoke_outbound`；TTL 仅按单调时钟接收时间判定，墙钟 `observed_at_ms` 仅展示，墙钟前后跳变不影响过期/重新激活；90 秒无新报告时视图显示 `unknown` 并保留最近结果与接收时间；`on_session_ready`/`on_session_closed` 清空该 peer 健康，重连后必须由新代际报告重新绑定（旧代际迟到报告被拒）。主动探针由 `HealthProbeService` 在独立线程按 30 秒周期、5 秒超时、最多 8 并发（独立于业务预算）探测启用且共享、声明 `health_check` 的条目：`http://`/`https://` 条目使用与 gateway 相同的锁定 hyper 1.13.1/hyper-util/http-body-util HTTP/1 客户端按消息边界解析，仅以 2xx/3xx 成功、响应体最多排空 64 KiB（不依赖 body 编码或 EOF）；`https://` 经 gateway 的 `tls` 模块拨号（信任根每次探测从 OS 信任库加载、证书与名称验证与转发一致、失败不降级明文）；`tcp_port` 条目仅验证 TCP 连通与可选 payload 收到响应字节（不蕴含 TLS 验证），连续 3 次失败转 `unhealthy`，单次成功恢复 `healthy`，无探针或探测不足为 `unknown`；轮次响应 watch 停止信号，排队任务取消、在途探针 abort 不记录状态；进程停止在 T0 即广播探针与节点停止信号，`stop_components_before(deadline)` 按 T0+200ms 共享截止（预留 50ms）等待并在超时后继续释放资源；存储/日志关闭由 `RuntimeClosables::close_storage_and_log` 在独立线程执行，等待至 T0+200ms 减 20ms 退出预留，正常毫秒级完成并退出 0，超时 detach 并如实报告 `storage-close` 未收齐、`log_sync_incomplete=true`（日志 `sync_all` 未完成）且退出 1；最终 stderr 摘要独立于存储/日志锁，汇总 `failures`（含 `health_probe`/`storage_close`/`threads_unjoined`/`cleanup`）、`threads_unjoined=`、`unjoined_threads=`、`cleanup_error=`、`log_sync_incomplete=`；SQLite 实际配置核实为 `journal_mode=delete`、`synchronous=FULL`，已确认写入在 commit 同步后返回，不依赖关闭动作，单独调用 `stop_and_join` 仍保留 150ms 局部预算；`peer` 对每个 Ready 会话按 owner 本机发布版本与活跃 inbound grant 每 30 秒发送 `health.report`（当前代际/版本内 `report_seq` 递增，换版重置）并在收到报告时经 `SessionEvent::HealthReportStream` 校验受理；健康诊断写入 daemon 日志（`health:` 前缀，无密钥、上游或 grant 值）。`health_check` 仅用于展示，不拦截任何请求，未接入被动转发结果；
- **管理面**：本机管理端点绑定、管理协议 1.0 服务端（全集无逐请求 minor 门限：`ping`/`status`/服务注册/`reload`/节点入网与撤销/只读节点诊断 `node_list`/`node_show`/对端拨号地址维护 `node_address_list`/`node_address_set`/`node_address_clear`/TCP 映射管理 `tcp_mapping_list`/`tcp_mapping_show`/`tcp_mapping_set_port`/`tcp_mapping_set_auto`）、64 KiB 响应统一出口与超长错误短消息回退（`node_list`、`node_address_*` 与 `tcp_mapping_list` 超限返回 `response_too_large`）、TCP 映射管理固定安全消息（原始 SQLite/内部诊断不上线）、管理面 `unlink` 对共享入网存储的 SQLite 锁竞争做有界重试（5s 截止、约 5ms 间隔；等待期间释放存储锁与本地撤销/TCP 准入/调用撤销门，节点运行时不被阻塞；成功恰好提交一次并只发布一次撤销通知与刷新调度；无 active/pending/offline 关系返回 `node_not_found`，竞争超时、停止观察或真实存储失败返回 `internal` 且关系状态/epoch/grant/操作、投影、映射与本地撤销状态不变）、Unix 中断感知的管理连接包装；
- **服务注册表**：`services/<group_id>.toml` 严格解析与校验、串行提交、原子文件持久化、不可变路由快照发布与有界通知；
- **本机 HTTP 网关接入**：`RegistryRouteSource` 消费路由快照、专用线程运行 `GatewayServer`/`GatewayListener`、启动握手（真实监听地址）、统一停止协调器与分阶段关闭预算；
- **错误与停止收尾**：启动失败与运行失败共用 `finalize_daemon`，单次 join 网关线程，校验任务归零/预算超限，按序释放管理端点、SQLite 与日志并决定退出码。

- **TCP 生产后端**：运行时强持有 `TcpCoordinator`，在 peer 启动前接齐准入与撤销；生产节点声明节点协议 1.0 与 `websocket:[1]`，装配 TCP 后端时追加 `tcp:[1]`、`tcp.complete:[1]`，通用 `HandshakeConfig::new` 默认声明 1.0 且能力为空。已提交的授权目录驱动回环端口自动分配、重启恢复与监听，拨号和既有连接使用独立的受限任务；映射 SQLite 操作在专属线程执行，监听 I/O、连接任务和宽限定时器由节点 runtime 管理。撤权同时删除对应投影及端口记录、保留目录水位，新连接立即拒绝，捕获的既有连接按原宽限截止关闭；删除或隐藏条目会释放映射，名称与上游变更保留既有连接。SQL 繁忙只做有界重试，映射或 SSH 监听致命退出会触发整个 daemon 失败收尾。映射管理（管理协议 1.0）经有界命令通道（容量 16，`tcp::management::TcpMappingHandle`）进入同一映射 worker：查询命令只读 SQLite，不触发刷新/分配/监听器变更；手动指定端口与恢复自动执行绑定先于事务的映射操作（`tcp::mapping::set_manual_port`/`restore_auto`），提交后先装新监听器再停旧监听器并等待释放，随后对已知 `unallocated` 行执行一次有界重试；worker 主循环按 stop > command > refresh 有序选择：停止请求总是优先，管理命令先于下一次目录刷新应答，且命令处理后若已合并刷新则立即执行，持续就绪的查询队列不饿死目录更新——持续查询下目录撤权/条目移除仍回收端口与映射，停止沿用既有 T0+200ms 共享停止预算；运行时在节点服务启动前创建命令通道并持有句柄（`DaemonRuntime::tcp_mappings()`），停止时关闭通道使未回复的管理/网关请求立即失败。网关 `/tcp/node:` 跳转由 `services::gateway` 的 `DaemonTcpEntryResolver` 经同一通道查询映射并复用 `TcpCoordinator::redirect_gate`（`entry_ready` 入口门禁的时点复用），只读、不创建监听器。真实双 daemon 用例见 `tests/tcp_daemon_e2e.rs`，平台范围为 Unix；Windows 与跨机阶段验收尚未完成。

边界之外：被动转发健康更新（仅主动探针）；离线分发包打包与 Linux/Windows 安装、服务控制、诊断由 `scripts/package.js` 与 `packaging/` 提供，见[首次部署与安装指南](../../docs/deployment/2026-12-24-首次部署与安装指南.md)。TCP 映射管理（管理协议 1.0）、CLI 端口命令与网关 `/tcp/` 跳转入口已接入；撤销协调、`relation.revoke` 通知与在途宽限期已由 CAB-015 实现。管理协议消息类型与节点消息编解码在 `nexcab-protocol`，HTTP 数据面在 `nexcab-gateway`，SSH 传输与认证身份在 `nexcab-transport`。

## 二进制入口与用法

```text
Usage: nexcabd [--home <path>]
       nexcabd --version
       nexcabd --help

Options:
  --home <path>  Override the runtime home directory (NEXCAB_HOME also applies)
  --version      Print the software version and exit
  --help         Print this help and exit
```

- `--version` 输出 `nexcabd <软件版本>`，版本字符串与 `status.software_version` 同源于 `nexcab_platform::version_line`（构建渠道派生，见[版本与发布规则](../../docs/development/2026-12-24-版本与发布规则.md)）；参数错误退出码 2。
- 无参数启动常驻守护进程：初始化运行时 → 绑定本机管理端点 → 启动网关线程并绑定回环监听 → 写并刷新启动日志 → 服务管理连接；Unix 上收到 SIGINT/SIGTERM、Windows 控制台模式下收到 `CTRL_BREAK_EVENT` 或 `CTRL_C_EVENT` 后执行分阶段关闭。
- **Windows 使用与运行条件**：`nexcabd.exe` 必须附加到控制台后启动并监听控制台事件（SSH 等无控制台会话需先创建控制台，例如 `AllocConsole` 或由控制台驱动程序启动）。**没有控制台时启动会输出明确诊断并以非零退出码（1）退出**。收到 `CTRL_BREAK_EVENT`（可由 `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 子进程PID)` 定向下发）或 `CTRL_C_EVENT` 后，进程执行与 Unix 相同的停止协调、预算和资源回收，正常收尾退出 0；启动就绪分界前观察到停止属于启动取消，会清理已取得资源并退出 1；重复事件保持单 T0、单次收尾，收尾中的后续事件仍由控制台处理器确认且不会强制终止进程。
- 未提供 `nexcabd` 运行中配置热加载命令；服务文件需通过 `nexcab reload` 或启停/更新操作生效，网关监听地址在启动时读取 `config.toml`。

### 升级工具内部接口

已校验的解包目录中，`nexcab update` 启动同包 `nexcabd` 的短时维护进程。进程负责校验并提取归档、核对安装来源、锁定实例、备份、迁移、同卷切换和验证，也提供状态查询、有限续作与全新隔离根恢复。维护入口在常驻服务初始化前分流。用户参数、JSON 报告和退出码见[升级、迁移与恢复指南](../../docs/deployment/2026-12-24-升级迁移与恢复指南.md)。

维护进程在持实例锁时只读打开源库，通过 SQLite 备份 API 写入排他创建的目标文件。后继迁移使用内置 SQLite 驱动，在暂存副本中按版本顺序执行声明的 SQL 计划。配置转换使用与守护进程配置解析共用的 `toml_edit`，按清单修改允许的键。安装器和服务入口也通过原生程序核验受控归档或升级账本。

### 运行目录布局

home 解析优先级：`--home <path>` > 环境变量 `NEXCAB_HOME` > 平台默认（Unix `$HOME/.nexcab`，Windows `%USERPROFILE%\.nexcab`）。布局（由 `nexcab-platform::HomeLayout` 定义并在 `DaemonRuntime::initialize_in` 中准备）：

| 路径 | 用途 |
|---|---|
| `config.toml` | 静态配置；不存在时创建带英文注释的 `[daemon]` 模板（表头生效、六字段全部注释），永不覆盖既有文件 |
| `identity/node_key` | Ed25519 节点私钥（OpenSSH PEM，Unix 权限 `0600`，目录 `0700`；Windows 身份目录以受保护仅属主 DACL 创建，密钥临时文件显式指定用户属主和 DACL，提交后不撤销，复用由同一文件句柄检查并读取） |
| `services/<group_id>.toml` | 本机服务组定义（唯一权威来源） |
| `data/nexcab.sqlite` | SQLite 动态状态库（完整 v1 单步建库，`SCHEMA_VERSION = 1`、`APPLICATION_ID` 识别：`local_identity` + `directory_snapshots` + `peers/relations/invites/enrollment_operations/grant_tombstones` + `local_directory_publications/remote_directory_watermarks/remote_directory_projections` + `peer_dial_addresses` + `tcp_mappings`） |
| `logs/nexcabd.log` | 每行格式为 `<unix-seconds> <LEVEL> <message>`。PEM 块替换为 `[redacted]`，脱敏后的消息正文连同截断标记最多 8 KiB。单文件轮转阈值为 1 MiB，最多保留 3 份历史。轮转失败时尝试继续追加，仍可能写入失败。见[日志轮转边界](../../docs/deployment/2026-12-24-首次部署与安装指南.md#日志轮转边界)。 |
| `cache/` | 可重建缓存目录（当前无生产写入方） |

### 配置示例

新装与推荐配置（`[daemon]`，六项均可省略并使用默认值）：

```toml
[daemon]
# 仅显示，不改变节点身份；默认系统主机名
name = "home-pc"
# SSH 节点监听端口，默认 5022；0 表示临时端口
port = 5022
# 监听 IP 列表，默认 [] = 全 IPv4/IPv6 独立双栈套接字（IPv6-only）；也可显式列出如 ["127.0.0.1", "::1"]
listen = []
# active（默认）主动拨打入网持久地址；passive 仅监听
mode = "active"
# HTTP 网关监听数值 IP:port，默认 127.0.0.1:5080；显式非回环允许但启动时记录安全警告
# （说明访问范围与远端服务暴露风险，不修改防火墙）
gateway = "127.0.0.1:5080"
# TCP 端口池，闭区间 [start, end]，默认 [50000, 50999]；作为 TCP 映射自动分配的候选端口范围
tcp_pool = [50000, 50999]
```

`[daemon]` 表（或内联 `daemon = { ... }`）仅允许上述六个字段，未知字段拒绝。`name` 非空且 ≤255 字符、无控制字符；`port` 为 0–65535 整数；`listen` 仅接受不带端口的数值 IP 字符串且不重复；`mode` 仅 `active`/`passive`；`gateway` 为数值 `IP:port`（允许非回环，拒绝域名）；`tcp_pool` 恰为两个 1–65535 整数且 `start <= end`。缺失的 `config.toml` 在首次启动时写入带英文注释的 `[daemon]` 模板（`[daemon]` 表头生效、六字段全部注释出默认值），既有文件永不覆盖。

网关入站凭据校验为可选的根级 `[gateway_auth]` 表（或内联 `gateway_auth = { ... }`），与 `[daemon]` 及 legacy 布局正交，两种布局下均可伴随：

```toml
[gateway_auth]
# 默认 false：可信网络前提，不做入站校验（既有行为不变）
enabled = false
# enabled = true 时必填且非空；每项 1..=256 字节，不含空白/控制字符/引号/逗号/分号/反斜杠，不得重复
tokens = ["change-me-high-entropy"]
```

`enabled` 为布尔（默认 `false`）；`tokens` 为字符串数组；未知字段拒绝。`enabled = true` 而 `tokens` 缺失/为空/非法时在绑定任何监听前拒绝并启动失败退出 1（fail closed）。凭据存于 `config.toml`（home 目录权限，与节点身份密钥同信任级别），不进入服务 TOML、共享目录、日志、错误体或命令行；凭据为配置驱动：无进程内运行期撤销集，撤销经从 `[gateway_auth].tokens` 移除令牌并重启 daemon 生效（持久路径），已泄露令牌在配置变更生效前仍可使用；管理面撤销命令与凭据签发/轮换工具尚未提供。开启后网关行为见[本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)：首连 `?token=<凭据>` 校验通过种 cookie `nexcab_gateway_token`，后续请求读 cookie；缺失/无效/已撤销凭据统一 401；keep-alive 后续请求逐次重验；凭据不进入业务上游、节点通道与日志。

网关监听仅由 `[daemon].gateway` 配置；原 legacy `[gateway]` 表已剔除，不再校验、不再配置监听，与其他未知表一样被保留并忽略。Legacy 配置（无 `[daemon]` 键，包括旧占位模板、空文件与旧版 `[node]`/`[node.peers]`）保持原行为与地址：网关回落到当前默认 `127.0.0.1:5080`、`[node] listen` 单套接字（默认 `127.0.0.1:0`）、`[node].mode` 默认 `passive`、`[node.peers]` 仍作为主动拨号首连地址；不静默扩大监听或丢弃拨号信息，启动日志记录 `WARN` 迁移提示。缺省/含未知根键或其它表的历史自定义配置保持兼容并忽略未知根键。`[daemon]` 与 legacy `[node]`/`[node.peers]` 混配、`[daemon]` 未知字段、非法值或坏 TOML 在绑定前拒绝并使启动失败退出 1；并存的 `[gateway]` 表被忽略、不构成混配。

SSH 节点监听：`[daemon]` 的 `listen = []` 展开为独立 IPv4 `0.0.0.0:port` 与 IPv6 `[::]:port`（`IPV6_V6ONLY`）套接字；新 schema 显式 IPv6 地址同样强制 IPv6-only；legacy `[node] listen` 单地址保留操作系统默认绑定语义（不强制 `IPV6_V6ONLY`，`bindv6only=0` 时 IPv6 通配套接字仍接受 IPv4-mapped 连接，与旧版一致、不扩大或缩小原有可达范围）。单栈宿主在不可用地址族时降级为单一地址族（按原生错误码识别 Unix `EAFNOSUPPORT`/`EPROTONOSUPPORT`/`EADDRNOTAVAIL` 与 Windows Winsock 对应值，同时兼容 `Unsupported`/`AddrNotAvailable` 错误类别；不吞掉其他未命名/原生错误），显式地址列表或端口冲突不做降级，绑定失败会关闭已绑定的部分套接字并使启动失败退出 1；两族均失败时报错退出 1。`node enrollment listening: <addr>[, <addr>...] node_id=<id>` 记录全部已绑定地址。

网关：`[daemon].gateway` 非回环（含 `0.0.0.0`/`[::]`）启动时写 `WARN security warning: ...`，说明可达范围、remote node services 暴露风险与“firewall rules are not changed”；守护进程不修改防火墙规则。`[gateway_auth].enabled = true` 时网关入口启用入站凭据校验（默认关闭），由 `services::gateway_auth::GatewayTokenStore` 实现 `nexcab_gateway::CredentialValidator` 并在 `GatewayService::spawn` 注入；启动日志不记录凭据值。

### 服务文件示例

`services/web.toml`（组 ID 取文件名去掉 `.toml`）：

```toml
name = "Web"
visibility = "local"
enabled = true

[[entries]]
id = "api"
name = "Web API"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/v1"
```

字段与校验规则：

- 组字段：可选 `name`（默认 `group_id`）、`visibility`（`local`/`shared`，默认 `local`）、`enabled`（默认 `true`）、可选 `health_check`、必需 `entries`（至少一项）。
- 条目字段：必需 `id`（节点内全局唯一）、`endpoint_type`（`http_path`/`tcp_port`）、`upstream`；`http_path` 必需 `endpoint`；`tcp_port` 禁止 `endpoint` 与 `auth`；可选 `name`、`visibility`、`auth`、`health_check`。
- 未知字段、重复字段、类型错误、非法组 ID、路径/上游错误拒绝为 `invalid_service`；条目 ID 重复、HTTP 端点重叠（跨组、含禁用组）、组 ID 大小写碰撞拒绝为 `service_conflict`。
- 每个服务组一个文件；`.tmp` 等非 `.toml` 文件加载时忽略；`<group_id>.toml` 文件名必须满足跨平台规则（≤255 字节总名、ASCII 字母数字开头、仅字母数字 `-_.`、不以 `.` 结尾、非 Windows 保留设备名首段）。

### 管理命令示例

在 `nexcabd` 使用当前用户默认管理端点运行时：

```sh
cargo run --bin nexcabd -- --home /path/to/home

# Query the running daemon over the local admin endpoint.
cargo run --bin nexcab -- status

# Import the service group from services/web.toml.
cargo run --bin nexcab -- service add services/web.toml
```

管理命令、输出格式与退出码由 `nexcab-cli` 提供，协议与语义见[本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)。

### 启动日志与发现

启动完成后日志包含并刷新：

```text
gateway listening: http://<actual-addr> pid=<pid>
admin endpoint listening: <endpoint>
```

实际端口通过该日志行发现（支持 `listen` 端口 `0`）；`nexcab status` 输出四行状态（`daemon: running`、`software_version`、`node_id`、`schema_version`）。停止时按序写入诊断：

```text
gateway shutdown budget: ...
gateway shutdown sequence: ...
shutdown: admin endpoint released
shutdown: closing storage and log
```

## 主要公开接口

### 管理面

| 接口/模块 | 说明 |
|---|---|
| `admin::AdminServer` | `bind(endpoint, status)`（无服务注册表时服务请求返回 `internal`）、`bind_with_services(endpoint, status, services)`、`endpoint()`、`status()`、`serve_one()`、`serve_connection(&mut S)`、Unix `accept_timeout(timeout)`、Windows `accept_cancelable(should_stop, poll_interval)` |
| `admin::OVERSIZED_ERROR_FALLBACK_MESSAGE` | 固定短 ASCII 文本 `message omitted: exceeds management frame limit` |
| `admin::ServeError` | `Ipc`、`Frame`、`Encode`、`ResponseTooLarge { length }`；`is_shutdown_cancelled()` 区分停止取消，`is_fatal_ipc()` 标记必须上报告警的等待/取消/回收异常 |
| `protocol::admin` 服务行为 | 同 major 协商较小 minor；1.0 为全集且无逐请求 minor 门限；未知/畸形请求返回 `unsupported_request`；错误响应超限保留协议版本与错误码并回退短消息；成功响应先按真实编码测量，≤64 KiB 才写出 |
| `app::run_daemon(home: Option<PathBuf>) -> ExitCode` | `nexcabd` 二进制与测试驱动共用的完整启动/服务/停止流程；`cfg(test)` 下包含生产核心路径的故障注入钩子（仅库测试构建，生产二进制无隐藏开关） |

### 服务注册与快照

| 接口/模块 | 说明 |
|---|---|
| `services::ServiceRegistry` | `open(services_dir, queue_capacity)` 加载初始快照（版本 0）；`add_group`、`update_group`、`remove_group`、`set_enabled`、`reload`；`current_snapshot()`、`snapshot_version()`、`services_dir()` |
| `services::RouteChangeConsumer` | `try_recv()`、`sync_latest(&registry)`；消费提示并比较版本、忽略旧版本，溢出或首次读取后调用 `sync_latest` 恢复最新快照 |
| `services` 导出 | `CommitOutcome { snapshot_version, notification }`、`NotificationOutcome`（`enqueued`/`queue_full`/`receiver_closed`）、`RouteChangeKind`、`RouteChangeNotification`、`ServiceError`、`DEFAULT_NOTIFICATION_QUEUE_CAPACITY = 32` |
| `services::config` | `parse_service_group(group_id, content)`、`render_enabled_update(group_id, content, enabled)`（保留 TOML 注释/格式） |
| `services/view.rs`（内部模块） | 服务视图转换与提交前响应 64 KiB 预校验：启动装载用 `validate_snapshot_query_responses`（仅 `service_list`/`service_show`，无通知），管理变更用 `validate_snapshot_commit_responses`（另含 `service_changed` 通知封闭枚举最坏变体联合测量） |

### 网关接入与生命周期

| 接口/模块 | 说明 |
|---|---|
| `gateway::RegistryRouteSource` | 实现 `nexcab_gateway::SnapshotProvider`；`new(registry, consumer)`、`registry()`、`has_consumer()`、`cached_snapshot()`、`refresh()`；首次读取 `sync_latest`，后续消费提示恢复 `queue_full`，接收端缺失/关闭时直读 `registry.current_snapshot()` |
| `gateway::GatewayService` | `spawn(listen_addr, routes, router, tcp_resolver, gateway_auth, coordinator, ws_sessions)` 启动专用 `nexcab-gateway` tokio 线程并绑定监听（`router` 为可选跨节点入口路由器，存在时经 `with_remote_router` 注册 `/api/node:` 路由；`tcp_resolver` 为可选 `/tcp/node:` 跳转解析器，缺省时对应路径返回 501；`gateway_auth` 为可选入站凭据校验器，缺省时不做入站校验；`ws_sessions` 为与服务登记共享的本地 WebSocket 会话表，登记提交按裁决 D 关闭对应会话）、`wait_ready(timeout)` 返回实际 `SocketAddr`、`join_thread()` 返回 `GatewayThreadResult { outcome, startup_error, panicked, runtime_dropped_at }`、`coordinator()`、`is_finished()`、Startup 超时 `GATEWAY_STARTUP_TIMEOUT = 10s` |
| `services::gateway_auth::GatewayTokenStore` | `from_config(&GatewayAuthConfig)`、`token_count`；实现 `nexcab_gateway::CredentialValidator`，每请求重验使配置变更在下一请求生效（含 keep-alive 复用连接）；无进程内运行期撤销集（撤销为改配置并重启）；`Debug` 仅计数不泄露凭据值 |
| `config` | `DEFAULT_NODE_LISTEN = 127.0.0.1:0`（legacy）、`DEFAULT_GATEWAY_ADDRESS = 127.0.0.1:5080`、`DEFAULT_DAEMON_PORT = 5022`、`DEFAULT_TCP_POOL_{START,END} = 50000/50999`、`MAX_PEER_ADDRESSES = 8`、`MAX_CONFIGURED_PEERS = 64`、`NodeMode::{Passive, Active}`、`NodeListener::{Single, Port}`、`NodeBindPlan { addresses, allow_family_fallback }`、`TcpPool { start, end }`、`DAEMON_CONFIG_TEMPLATE`、`LEGACY_MIGRATION_HINT`、`DaemonConfig { name, gateway_listen, node_mode, node_peers, node_listener, tcp_pool, gateway_auth, legacy, node_listen }`、`GatewayAuthConfig { enabled, tokens }`、`MAX_GATEWAY_AUTH_TOKEN_LEN`、`load_config(path)`、`parse_config(content)`、`ConfigError`（含 `InvalidDaemon`/`Mixed`/`InvalidGatewayAuth`） |
| `runtime::DaemonRuntime` | `initialize(explicit_home)`、`initialize_in(home)`、`home()`、`identity()`、`node_id()`、`schema_version()`、`config()`、`gateway_listen()`、`node_listen()`、`node_service_addr()`、`node_service_addrs()`、`status()`、`log_info`/`log_warn`/`log_error`/`*_flush`、`store`/`store_mut`、`services()`、`gateway_routes()`、`is_shutdown()`、`shutdown()`；Drop 兜底清理 |
| `identity::Identity` | `load_or_create(identity_dir)`、`node_id()`、`created()`、`keypair()`；首次写入采用不覆盖的原子创建（并发初始化时后到者加载已有身份）；损坏/不安全/非普通文件拒绝而非重新生成 |
| `logging::Logger` | `open`、`info`/`warn`/`error`/`log`、`flush`、`close`；`redact_secrets`、`sanitize_log_message`；`REDACTED_PLACEHOLDER` |
| `directory_store::DirectoryStore` | `open`、`schema_version`、`close`、`replace_snapshot(&DirectoryUpdate)`、`load_snapshot(node_id)`、`load_all()`、`remove_snapshot(node_id)`；读取时校验编码消息类型与行元数据一致性 |
| `storage` | `SCHEMA_VERSION = 1`、`APPLICATION_ID = 0x4E584342`、`Migration`/`MigrationContract`、`MIGRATIONS`、`open_database`、`schema_version`、`migrate`；完整 v1 单步建库（12 表含 `local_identity` 单行不变量与 `tcp_mappings` 复合主键 + 部分唯一索引 `tcp_mappings_port_unique`）结构契约校验；只读识别预检（DB 头、`application_id`、`user_version`、伴生文件/sidecar、`integrity_check`、文件对象标识核对）先于任何可见写入；事务迁移引擎为后继版本与测试回退场景保留，基线重置后无逐版迁移路径 |
| `tcp::mapping` | `PortBinder`/`PortBindFailure`（端口绑定抽象，供监听器任务实现或替身替换）、`TcpMapping`/`MappingMode`/`MappingState`、`allocate_auto`/`rebind_mapping`/`restore_all`/`retry_unallocated`（自动分配与重启恢复，绑定成功原样交回同一 handle，事务失败释放 handle 且不留行）、`set_manual_port`/`restore_auto`（手动指定端口与恢复自动：绑定先于 `BEGIN IMMEDIATE` 事务、提交后交回新 handle，失败分类 `MappingCommandError::{PortConflict, PortUnavailable, PoolExhausted, Missing, Storage}`）、`load_all_mappings`/`load_mapping`/`remove_mapping`/`upsert_mapping` |
| `shutdown_stream::ShutdownAwareStream` | 包装管理连接字节流，在每次读/写尝试前（含 `Interrupted`/`WouldBlock` 重试）检查共享停止/失败/线程退出状态；`WaitableStream` 抽象供测试驱动 |

### 节点对端连接

| 接口/模块 | 说明 |
|---|---|
| `peer::PeerManager` | `new(local_node_id, local_key, dispatcher, directory, cfg)`、`start()`、`offer_accepted(TransportSession)`（原 `SessionHub` 消费方，按认证对端路由到 worker）、`refresh_peer(peer)`（link/unlink 后重读关系与配置；显式刷新以粘性信号合并并必达，不受普通请求队列满影响）、`ensure_connected(peer)`（普通连接请求，合并为单次评估；不重置退避/永久失败，不提前拨号）、`status(peer)`/`statuses()`、`transitions()`（有界状态迁移记录）、`shutdown()`（停止门控先于待处理刷新/到期重试/队列命令；停 worker、取消拨号/退避/握手并 join；worker 创建/join 注册与停止状态同锁，停机开始后不新建 worker）；`shutdown` 后 `offer_accepted` 直接断开迟到会话 |
| `peer::PeerDirectory` / `StorePeerDirectory` | 每轮重读 mode（`[daemon].mode` 或 legacy `[node].mode`）、legacy `[node.peers]` 与 SQLite：活跃关系门禁（`relations`）、issuer 侧 `peers` 行（公钥/地址）、applicant 侧已提交入网操作的 `result` 元数据（issuer 公钥、地址、`pin`）；新 schema `node_peers` 恒空，仅用入网持久地址；无凭据/地址时给出 `MissingCredential`/`MissingAddress` 原因 |
| `peer::PeerCore` | 纯状态机：`plan`（拨号/取消/关闭指令；Ready 会话的地址快照与当前有效列表不一致时关闭旧会话并重新拨号，connecting 时在途拨号目标被移出列表则取消并改拨；worker 另在每次评估先退役目标已移出列表的非 Ready 拨号驱动，并由新拨号取代在途拨号）、`on_dial_failed`（瞬时退避 vs 永久凭据/协议失败）、`on_ready`（携带建立时的有效拨号地址列表，返回 `Accepted`/`Replaced`/`DuplicateKept`/`Stopped`）、`on_heartbeat`（仅当前代际严格递增）、`on_ttl_expired`、`on_session_closed`、`on_refresh`、`on_stop`、`status()` |
| `peer::PeerRuntimeConfig` | 默认 `heartbeat_interval = 30s`、`heartbeat_ttl = 90s`、`backoff_base = 1s`、`backoff_max = 30s`、`jitter_percent = 20`（测试可注入短间隔） |
| `peer::DialCredential` | `PublicKey(PublicKey)`（入网记录的完整公钥）或 `Fingerprint(SHA256:...)`；缺失/不匹配（`PinMismatch`）拒绝连接 |
| 状态与原因 | `PeerConnectionState::{Offline(OfflineReason), Connecting, Ready{generation, initiated_by_local}}`；`OfflineReason`：`Stopped`、`PassiveOnly`、`NoActiveGrant`、`MissingAddress`、`MissingCredential`、`DialFailed`、`HandshakeFailed`、`CredentialRejected`、`ProtocolIncompatible`、`HeartbeatExpired`、`SessionClosed` |
| 配置常量 | `NodeMode::{Passive, Active}`、`MAX_PEER_ADDRESSES = 8`、`MAX_CONFIGURED_PEERS = 64` |
| 对端日志 | 每次状态迁移、拨号尝试、失败原因/重试间隔与恢复都会向 `logs/nexcabd.log` 追加一行 `peer <node_id> state=<connecting|offline:<reason>|ready generation=N initiated_by_local=bool> attempt=N dial_attempts=N retry_ms=<ms|-> address=<ip:port|-> last_heartbeat_seq=N`；纯心跳刷新不重复记行，日志经统一 PEM 脱敏且不含私钥或指纹 pin |

### SQLite 连接与调度

每个 `DaemonRuntime` 为经过预检的数据库建立一条有界队列。目录快照、入网、目录同步、健康查询和 TCP 映射各自持有一个连接。TCP 的连接在绑定监听前完成文件身份和私有 TEMP 对象校验，随后移交映射线程。库文件仍使用 `DELETE` 日志和 `FULL` 同步。单独打开的维护连接及其他进程由 SQLite 自身协调。

- 每次执行一个短查询、一次事务或一组私有 TEMP 更新。执行者、排队者和等待空闲通知的请求合计最多五项。其中一项留给 TCP 映射线程，防止并发请求挤掉后台刷新。进程首次发布目录成功前，另外四项中有一项留给启动发布，发布成功后该名额立即归还普通请求。名额只保证能排队，不改变队列顺序。多次查询不保证共享同一个快照。
- 先取业务锁，再申请数据库许可。同步单次操作在队列中按先后顺序获准执行，普通连接最多排队 60 毫秒，TCP 专用线程最多 5 秒，调用期限更早时取较早者。可重新校验的限时操作遇到内部占用时先退出本次尝试，释放存储锁和相关准入锁，在锁外等空闲通知。已入队的同步操作先行。收到通知后要重新校验并竞争许可，等通知不预留执行权，也可能耗尽原期限。异步调用等待时让出执行线程。
- [数据库等待策略](src/storage/scheduler/retry.rs)统一处理截止、停止和外部争用。排队和允许的重试共用调用期限，普通连接的 60 毫秒上限不会提前截断这些限时重试。只有原本可重试的读取或尚未开始事务的操作遇到明确的 `SQLITE_BUSY` 或 `SQLITE_LOCKED` 时才按约 5 毫秒间隔等待。等待前释放许可。写入在预检后、开始事务前复核停止和适用期限。事务开始后按实际提交或回滚结果结算，事务体和提交失败均不自动重做。业务锁等待和已发起的 SQLite 调用可能超出等待期限。
- 申请端首读与三次写入共用 5 秒，各步骤保留一次即时尝试。接收端绑定仅从首次 `BEGIN IMMEDIATE` 遇到外部争用起计 50 毫秒，上层更早的截止仍然有效。TCP 映射只在普通 `SQLITE_BUSY` 且确认没有事务时才在原 5 秒内重新预检和尝试开启事务。TCP 事务体和提交沿用连接原有的忙等待设置。诊断读取 `node show` 和 `node list` 不自动重试，外部排他锁或队列超时仍可能返回 `internal`。
- TCP 启动清理、恢复和首次刷新共用节点启动的绝对截止。收到停止信号、超时或启动交接失败时，调度器阻止后续事务。监听地址和对端管理器交接成功后才解除启动期限。尚未关闭的数据库连接保留文件身份登记和实例锁。
- 关停时拒绝新准入并唤醒等待者。管理线程正在等答时，排队者也会定期检查进程停止状态。归还许可时若发现遗留事务或执行者正在因异常退出，该实例停止接纳数据库操作。调度拒绝和 SQLite 实际锁争用分别处理。

### 关闭与退出码

- 启动失败（home/配置/日志/身份/存储/服务加载/管理端点/网关绑定/握手/启动目录发布（含竞争重试超时）/日志刷新失败，以及 Windows 无控制台/控制台处理器注册失败）统一清理本次自有资源、保留既有数据并退出 1；参数错误退出 2；`--version`/`--help` 退出 0。
- 启动取消以最终停止检查为分界（两次启动日志刷新且最终检查通过之后才算就绪）：分界前观察到停止时清理已取得资源、记录 `startup cancelled at stage=<stage>` 并退出 1；分界后正常信号且自然排空、无失败位、预算内退出 0。真实失败位优先并保持非零退出；重复停止不重设 T0，只做一次收尾。
- 运行期正常信号（Unix SIGINT/SIGTERM；Windows 控制台 `CTRL_BREAK_EVENT`/`CTRL_C_EVENT`）且自然排空、无失败位、预算内退出 0；网关监听/线程失败、panic、任务中止、排空或收齐超限、管理 IPC 等待/取消/回收异常、日志/清理失败退出 1。
- 共享绝对期限：排空 `D = min(G + 100ms, T0 + 120ms)`，任务收齐诊断截止 `T0 + 120ms`，线程目标 `T0 + 160ms`，总释放 `T0 + 200ms`；`std::time::Instant` 严格大于比较，恰好到点不算超限。
- 收尾顺序：发布停止/失败并通知组件 → 单次 join 网关线程 → 核对任务归零与各预算 → 收齐节点监听与健康探针线程 → 写 `gateway shutdown budget:`/`gateway shutdown sequence:` → 释放管理端点并写 `shutdown: admin endpoint released` → 在独立线程写 `shutdown: closing storage and log` 并关闭 SQLite/日志。总释放超限发生在日志关闭之后时写 stderr。
- 节点监听与健康探针共用 `T0 + 150ms` 的等待截止，存储与日志关闭线程使用 `T0 + 180ms` 的等待截止。每次轮询请求的休眠最多 1ms，且最多为当时的剩余预算。到达截止时再次检查线程，收齐已完成的线程，仍在运行的线程记入停机诊断。
- Unix 管理 accept 使用 10 ms 轮询并处理 `EINTR`；管理连接经 `ShutdownAwareStream` 在阻塞残帧读/写时可被停止或网关线程退出唤醒，无需新管理流量。
- Windows 控制台处理器在初始化前注册（只写入进程静态原子并返回 TRUE，其他事件返回 FALSE；同时清除 `CREATE_NEW_PROCESS_GROUP` 继承的 CTRL+C 忽略标志）；管理服务端使用按操作独立事件的 overlapped 命名管道流，按 10 ms 轮询停止谓词，停止时对指定操作调用 `CancelIoEx` 并核实最终结果；普通客户端断连只影响当前连接（含连接后立即断开的 `ERROR_NO_DATA`），等待/取消/回收真实故障会传至协调器并使退出码为 1；取消流关闭服务端句柄时不调用阻塞的 `FlushFileBuffers`/`DisconnectNamedPipe`，已写响应在停止后仍可由正常客户端完整读回。

## 内部实现与源码地图

文件组织与拆分维护约定见[源码组织与维护建议](../../docs/development/2026-12-17-源码组织与维护建议.md)。模块采用 `foo.rs` 入口 + `foo/` 私有子模块，公开路径由入口保留。

| 文件 | 职责 |
|---|---|
| [`src/main.rs`](src/main.rs) | `nexcabd` 参数解析（`--home`、`--version`、`--help`）并委托 `app::run_daemon` |
| [`src/maintenance.rs`](src/maintenance.rs) | 随包原生维护入口，协调归档校验、独立安装预检、备份、迁移、切换、验证、查询及恢复 |
| [`src/app.rs`](src/app.rs) | 应用模块声明与常量、`run_daemon` 重导出；启动、信号、服务循环、收尾和测试分别位于 `src/app/` |
| [`src/app/startup.rs`](src/app/startup.rs) | 启动顺序、管理端点绑定（`with_tcp_mappings(runtime.tcp_mappings())`）、网关线程握手（`/tcp/` 解析器接入）与启动日志刷新 |
| [`src/app/signals.rs`](src/app/signals.rs) | Unix 信号与 Windows 控制台事件处理、停止请求原子量与事件统计 |
| [`src/app/serve.rs`](src/app/serve.rs) | 管理连接接受与服务循环（Unix 中断感知流、Windows 可取消命名管道） |
| [`src/app/shutdown.rs`](src/app/shutdown.rs) | 统一资源收尾、退出码判定、共享期限预算与关闭诊断摘要 |
| [`src/app/test_hooks.rs`](src/app/test_hooks.rs) | 仅测试使用的 barrier、故障注入、触发器和延迟钩子 |
| [`src/app/tests.rs`](src/app/tests.rs) · [`src/app/r5_tests.rs`](src/app/r5_tests.rs) · [`src/app/windows_tests.rs`](src/app/windows_tests.rs) | 启动/收尾注入测试、停止预算回归与 Windows 子进程驱动测试 |
| [`src/lib.rs`](src/lib.rs) | daemon 库模块导出 |
| [`src/admin.rs`](src/admin.rs) | `AdminServer`、请求分派（含节点诊断响应、节点地址维护响应、TCP 映射管理分派与目标分类、`node_list`/`node_address_*`/`tcp_mapping_list` 64 KiB 预测量、固定安全消息映射）、服务视图响应、64 KiB 统一响应出口与超短错误回退 |
| [`src/runtime/config.rs`](src/runtime/config.rs) | `config.toml` 解析与校验：`[daemon]` 六项（name/port/listen/mode/gateway/tcp_pool）默认值与非法/未知字段拒绝、legacy `[gateway]` 表忽略、legacy `[node]`/`[node.peers]` 保留原行为与地址、混配拒绝、`[gateway_auth]`（enabled/tokens）校验与两种布局正交解析、`DAEMON_CONFIG_TEMPLATE`、迁移提示与网关暴露警告文本、`NodeListener::bind_plan()` 双栈绑定计划 |
| [`src/runtime.rs`](src/runtime.rs) | `DaemonRuntime` 初始化冻结顺序（第 0 步只读路径安全 → 最小私有目录与实例锁 → 主库/sidecar 分流：已有库识别预检 + 身份/归属 + 只读配置核对，新建库布局/配置/身份/staging/硬链接序列）与 `shutdown` 清理顺序；可见写入与组件连接仅在全部预检成功后发生；启动时创建映射管理命令通道并持有 `TcpMappingHandle`（`tcp_mappings()`）；启动目录发布有界重试入口 `publish_directory_at_startup_until` 与截止常量 `STARTUP_PUBLICATION_TIMEOUT`（5s） |
| [`src/runtime/identity.rs`](src/runtime/identity.rs) | Ed25519 身份密钥加载/创建、Unix 权限位与 Windows DACL 校验（经 `windows_acl::verify_key` 按句柄校验和无覆盖重命名，发布者关闭前遇共享冲突最多重试 2 秒，超时报 IdentityBusy）、`Debug` 脱敏 |
| [`src/runtime/logging.rs`](src/runtime/logging.rs) | 追加日志、PEM 块脱敏、单行化清洗 |
| [`src/runtime/atomic.rs`](src/runtime/atomic.rs) | 同目录短临时文件 + `sync_all` + 硬链接（新建）/rename（替换）原子写入；Unix 目录同步尽力而为 |
| [`src/storage.rs`](src/storage.rs) | SQLite 识别、预检与 schema 契约模块入口（`storage/` 子模块：识别预检、完整 v1 建库、结构契约、TEMP 围栏、目录快照与模板） |
| [`src/storage/scheduler.rs`](src/storage/scheduler.rs) | 专属连接、读写许可、原调用期限与事务结束状态校验 |
| [`src/storage/scheduler/queue.rs`](src/storage/scheduler/queue.rs) | 同库读写的有界排队、停止检查与唤醒 |
| [`src/storage/scheduler/retry.rs`](src/storage/scheduler/retry.rs) | 管理单次操作和跨步骤的期限、外部争用退避、事务开始后的禁止重试条件及 TCP 映射写入准入 |
| [`src/directory/store.rs`](src/directory/store.rs) | `directory_snapshots` 表的目录快照读写与消息/元数据一致性校验 |
| [`src/services/mod.rs`](src/services/mod.rs) | 服务模块导出与 `ServiceError` |
| [`src/services/config.rs`](src/services/config.rs) | TOML 严格解析、`render_enabled_update` |
| [`src/services/registry.rs`](src/services/registry.rs) | `ServiceRegistry` 串行提交、候选快照校验、原子持久化、不可变快照发布、有界通知队列 |
| [`src/services/view.rs`](src/services/view.rs) | 管理视图转换与提交前响应 64 KiB 预校验（启动装载查询响应与管理变更联合响应集） |
| [`src/services/gateway.rs`](src/services/gateway.rs) | `RegistryRouteSource`、`GatewayService` 专用线程、启动握手、`ThreadExitGuard`、受控 panic 捕获、`GatewayThreadResult`；`DaemonTcpEntryResolver` 实现 `nexcab_gateway::TcpEntryResolver`（`/tcp/node:` 跳转解析）并经 `GatewayService` 可选接入 `with_tcp_entry_resolver`；可选 `with_gateway_auth` 接入入站凭据校验 |
| [`src/services/gateway_auth.rs`](src/services/gateway_auth.rs) | `GatewayTokenStore`：配置驱动的凭据存储（BTreeSet 令牌，无进程内撤销集），实现 `nexcab_gateway::CredentialValidator`；`from_config`/`token_count`；`Debug` 仅暴露计数不泄露凭据值 |
| [`src/admin/stream.rs`](src/admin/stream.rs) | 中断感知管理流包装 |
| [`src/node.rs`](src/node.rs) | 节点模块声明与公开重导出；`session` 子模块入口 |
| [`src/node/types.rs`](src/node/types.rs) | `NodeError`、协议/daemon 模式与状态转换、管理视图转换和时间辅助 |
| [`src/node/manager.rs`](src/node/manager.rs) | `NodeManager` 构造、身份/存储/对端挂接、邀请签发与 `unlink` 及撤销宽限期刷新；签发和撤销各有 5 秒期限，由调度器在事务开始前处理排队和写锁竞争，等待前释放协调锁与存储锁，停止时中止等待。重试签发时沿用本次随机值，按本次尝试的时间计算有效期，确保返回值与落库一致 |
| [`src/node/status.rs`](src/node/status.rs) | 只读节点诊断：按有效（`active`）入网关系列出/查询节点，合并 `PeerManager` 已发布连接状态为安全视图（`online`/`connecting`/`offline`+归类原因/`unavailable`，无 worker 时 `unavailable`，在线不残留离线原因）；不返回关系方向、地址/pin/密钥/令牌/原始错误（诊断错误按错误类别返回固定安全消息），不修改连接生命周期 |
| [`src/node/link.rs`](src/node/link.rs) | 申请端邀请绑定、恢复与确认链路、并发重复加入单飞门（`link_gate`）、协议结果转换和错误映射。正常加入时，首次按邀请摘要查找申请记录及后续创建、准备、最终落库共享从首读开始的 5 秒重试期限，各步骤均先尝试一次。在事务开始前由调度器处理本地排队和明确的 SQLite 争用，等待前释放存储锁并保留单飞门，收到停止请求或期限耗尽时返回原争用错误。首读成功后按当前时间判断邀请有效期，本地重试不会重发网络请求 |
| [`src/node/revocation.rs`](src/node/revocation.rs) | `RemoteRevocationApplier` 远端撤销应用与目录/健康缓存失效协调 |
| [`src/node/authority.rs`](src/node/authority.rs) | `DaemonAuthority` 入网授权、准备、确认、恢复与关系查询实现。接收端首次即时绑定沿用校验时刻，排队后的尝试重新检查邀请有效期。只有本地 `BEGIN IMMEDIATE` 明确返回 `SQLITE_BUSY` 或 `SQLITE_LOCKED` 时，才在释放存储锁后按约 5 毫秒间隔异步等待，首次争用后共用 50 毫秒上限。再次开启事务前复核停机、截止和邀请有效期。前置检查、事务体和提交失败均不重试，等待随调用取消，不重发请求 |
| [`src/node/listener.rs`](src/node/listener.rs) | `EnrollmentService` 受限 SSH 监听、`PeerManager` 启动、Ready 会话移交、停机 join 与 `local_fingerprint`；`spawn_with_coordinators` 携带 TCP 协调器、持有预检连接的映射分配器和命令通道接收端，映射 worker 随服务启动并在停止时关闭通道 |
| [`src/peer.rs`](src/peer.rs) | CAB-011 `PeerManager`/`PeerCore`/`StorePeerDirectory`/`PeerRuntimeConfig`/`PeerDirectory`：每 peer 单 worker 状态机（active/passive、地址重读与轮换、换址失效旧会话、退避与抖动、双 active 收敛、同向重复保留已 Ready、旧代际/旧驱动事件隔离、心跳定时收发与 TTL 过期、撤销与停止取消及迟到连接关闭）、状态快照与迁移记录 |
| [`src/node/session.rs`](src/node/session.rs) | 会话模块声明与公开重导出 |
| [`src/node/session/types.rs`](src/node/session/types.rs) | 握手配置、协商/Ready 上下文、关闭原因、会话事件/错误与超时常量 |
| [`src/node/session/handshake.rs`](src/node/session/handshake.rs) | `SessionDispatcher`（`accept`/`dial`）、代际分配、hello/session.ready 交换、主版本 1 门禁与身份校验 |
| [`src/node/session/dispatch.rs`](src/node/session/dispatch.rs) | `DispatchedSession` 事件泵、心跳过滤、业务流分类、控制消息发送与任务回收 |
| [`src/node/session/io.rs`](src/node/session/io.rs) | 节点消息帧读写与增量帧读取辅助 |
| [`src/node/session/hub.rs`](src/node/session/hub.rs) | `SessionHub` 的 Ready 登记与最后心跳记录 |
| [`src/directory/sync.rs`](src/directory/sync.rs) | 目录同步模块声明与公开重导出 |
| [`src/directory/sync/types.rs`](src/directory/sync/types.rs) | 错误、应用/发布结果、水位与同步状态、内部协调状态 |
| [`src/directory/sync/coordinator.rs`](src/directory/sync/coordinator.rs) | 协调器生命周期、发布订阅、grant 查询、显示名解析、会话代际围栏与 outbound 撤销 |
| [`src/directory/sync/publish.rs`](src/directory/sync/publish.rs) | owner 共享目录运行期/启动发布、失败可用性、监听通知、本地发布读取与 `directory.sync` 响应 |
| [`src/directory/sync/cache.rs`](src/directory/sync/cache.rs) | consumer 全量/推送快照应用、版本与摘要判定、owner 回退诊断、水位/投影读取与路由状态 |
| [`src/directory/sync/store.rs`](src/directory/sync/store.rs) | 代际夹持、SQLite 水位/投影写入与发布快照解码 |
| [`src/directory/sync/content.rs`](src/directory/sync/content.rs) | 共享条目筛选、目录更新规范化与内容摘要 |
| [`src/services/health.rs`](src/services/health.rs) | 健康模块声明与公开 API 重导出 |
| [`src/services/health/types.rs`](src/services/health/types.rs) | 健康错误、报告结果、视图、内部协调状态、常量与单调/墙钟时钟 |
| [`src/services/health/report.rs`](src/services/health/report.rs) | `HealthCoordinator` 生命周期、会话挂钩、报告受理、探针记录和报告构建 |
| [`src/services/health/view.rs`](src/services/health/view.rs) | 视图读取、缓存授权/版本重校验与 TTL 过期 |
| [`src/services/health/store.rs`](src/services/health/store.rs) | 活跃 outbound grant 与目录投影的 SQLite 查询 |
| [`src/services/health/probe.rs`](src/services/health/probe.rs) | 主动 HTTP/TCP 探针、探针状态跟踪、并发探针轮次与 `HealthProbeService` 线程生命周期 |
| [`src/services/health/tests.rs`](src/services/health/tests.rs) | 探针服务有界 join 回归测试 |
| [`src/services/invoke.rs`](src/services/invoke.rs) | 跨节点调用模块声明与公开 API 重导出 |
| [`src/services/invoke/budget.rs`](src/services/invoke/budget.rs) | 调用限制、准入错误、全局/单服务预算、排队票据与许可守卫 |
| [`src/services/invoke/coordinator.rs`](src/services/invoke/coordinator.rs) | `InvocationCoordinator` 状态、构造、会话代际围栏、预算查询与诊断 |
| [`src/services/invoke/revocation.rs`](src/services/invoke/revocation.rs) | 撤销发布、拒绝状态、在途 lease 捕获与宽限期强制取消定时器 |
| [`src/services/invoke/admission.rs`](src/services/invoke/admission.rs) | owner 准入复核、`InvocationLease` 生命周期与入站 HTTP 流处理 |
| [`src/services/invoke/route.rs`](src/services/invoke/route.rs) | 入口 `/api/node:{node_ref}` 路由、远端 owner 连接打开与 accept/reject 映射 |
| [`src/services/invoke/budget/tests.rs`](src/services/invoke/budget/tests.rs) | 预算并发、取消、截止与排队计数回归测试 |
| [`src/tcp/forward.rs`](src/tcp/forward.rs) | `TcpCoordinator` 状态、会话跟踪、租约/预算查询、撤销与条目变化捕获、强制取消和入口拒绝诊断 |
| [`src/tcp/forward/budget.rs`](src/tcp/forward/budget.rs) | TCP 限制常量（每服务 16、全局 128、建连/拨号/应答/宽限/64 KiB 缓冲）与 RAII 许可 |
| [`src/tcp/forward/owner.rs`](src/tcp/forward/owner.rs) | owner 侧准入 5.0–5.7、锁外拨号与复核、单次 accept/reject 与双截止写窗口、复制阶段资源释放 |
| [`src/tcp/forward/entry.rs`](src/tcp/forward/entry.rs) | 入口侧 `entry_ready` 门禁、`redirect_gate`（`/tcp/` 跳转复用的时点门禁检查）、预算许可、有界建连（开流/写 `tcp.open`/读应答）、隧道取消与拒绝诊断 |
| [`src/tcp/forward/copy.rs`](src/tcp/forward/copy.rs) | 双向有界复制：缓冲恒 ≤64 KiB（clamp 上界）、写阻塞反压、干净 EOF 半关闭、错误/强制取消/对端完全关闭（`ForwardStream`/`PeerClosedSignal`/`ChannelSide`/`PeerCloseKind`，按角色与三条件语义处理：入口为关闭方且仅在 `Completed` 后发送协商的完成标记、发送失败按中止处理；owner 正常完成等待入口关闭；owner 仅在「对端 EOF + 本端通道 EOF 实发 + 对端完成标记确认」时优雅排空，缺任一条件一律中止立即停止，无计时与进度猜测）结束双方向 |
| [`src/tcp/forward/tests.rs`](src/tcp/forward/tests.rs) | 准入拒绝不拨上游、accept 前零转发、宽限复核、写窗口为零、取消释放一次、半关闭与背压、入口侧对端关闭立即中止、owner 侧无 EOF 关闭立即中止、owner 侧仅对端 EOF 但本端未发 EOF 时立即中止、owner 侧双方 EOF 已发但缺完成标记时立即中止（R6 反例）、owner 侧本端 EOF 发送瞬间收到关闭仍优雅排空、owner 侧双向 EOF 后优雅关闭无限期排空暂停接收端、owner 完成等待入口关闭及取消可中断、缺 `tcp.complete` 时入口/owner 协议门禁禁用、完成标记发送失败按中止处理、缓冲上界 clamp 与连续拒绝有界回归 |
| [`src/tcp/mod.rs`](src/tcp/mod.rs) | TCP 模块声明：`forward`/`listener`/`mapping` 公开，`management`/`runtime` crate 内部 |
| [`src/tcp/mapping.rs`](src/tcp/mapping.rs) | 映射行纯函数：自动分配/重启恢复、手动端口与恢复自动（`set_manual_port`/`restore_auto`，绑定先于事务、`MappingCommandError` 分类）与键过滤型有界重试 `retry_unallocated_keys` |
| [`src/tcp/management.rs`](src/tcp/management.rs) | 有界管理命令通道（容量 16）：`TcpMappingHandle` 的 blocking/async `list`/`lookup`/`set_port`/`set_auto`，队列满/关闭返回 `Unavailable`，不使用无界队列 |
| [`src/tcp/runtime.rs`](src/tcp/runtime.rs) | 映射 worker 主循环（stop > command > refresh 有序选择，命令处理后合并刷新使持续就绪队列不饿死目录更新）、管理命令执行与提交后有界重试、监听器准入门禁更新 |
| [`src/tcp/listener.rs`](src/tcp/listener.rs) · [`src/tcp/listener/directory.rs`](src/tcp/listener/directory.rs) | 回环监听器目录：known 端口与待清理集合、`replace_listener`（先装新再停旧并等待释放，更新 known 端口）、`retry_listener_less` 有界重试与 `shutdown` |
| [`tests/`](tests) | 集成测试，覆盖管理 IPC、服务注册、身份、运行时生命周期、SQLite 迁移、目录存储、关闭资源、网关服务、入网/会话与真实进程 E2E；`peer_lifecycle` 覆盖 CAB-011 双平台对端状态机（真实 SSH 传输、回环端口、可注入目录与短间隔） |
| [`Cargo.toml`](Cargo.toml) | 依赖 `nexcab-core`、`nexcab-gateway`、`nexcab-platform`、`nexcab-protocol`、`nexcab-transport`、`rusqlite 0.44.0`（`bundled`/`backup`）、`serde_json 1.0.157`、`socket2 0.6.7`、`tokio 1.54`（`rt`/`net`/`sync`/`time`）、`toml_edit 0.25.22`（`default-features = false`，`parse`/`display`）；Unix `libc 0.2`；开发依赖 `nexcab-client`、`tempfile 3.27`、tokio 扩展特性 |

## 上下游依赖关系

- **依赖**：
  - `nexcab-core`：服务领域校验、`RouteSnapshot`、路由匹配；
  - `nexcab-platform`：home 布局、IPC 监听/流、Unix 非阻塞等待；
  - `nexcab-protocol`：管理协议 1.0、管理帧、节点消息与目录快照编解码；
  - `nexcab-transport`：`NodeKeypair` 身份密钥编码与 node_id 派生、`ClientConfig`/`dial`（公钥/指纹 pin）、`TransportSession`/`TransportStream`；
  - `nexcab-gateway`：HTTP 数据面、`GatewayListener`/`GatewayServer`、`StopCoordinator`；
  - 外部依赖：`rusqlite`（bundled SQLite）、`serde_json`、`sha2`、`socket2`、`tokio`、`toml_edit`、Unix `libc`。随包维护复用这些依赖，并用 `flate2`、Linux 的 `tar` 和 Windows 的 `rawzip` 读取归档。依赖版本与 Rust 最低版本沿用工作区锁定配置。
- **上游调用方**：`nexcab` 的管理命令连接常驻实例的管理端点，包内 `nexcab update` 启动短时维护进程。`nexcab-client` 被 daemon 开发测试使用，真实进程测试由本 crate 集成测试驱动。
- **不依赖**：`nexcab-cli`（生产依赖中没有 CLI，避免循环）。节点监听与主动拨号均由本 crate 的 `node`/`peer` 模块驱动 `nexcab-transport` 完成。

## 已实现功能

- CAB-011 对端连接状态机：每 peer 单 worker 与单重试任务；`[daemon].mode` 默认 `active`（legacy 默认 `passive`），passive 不拨号，active 按每轮重读的入网持久地址（与 legacy `[node.peers]`）及入网记录的公钥/指纹拨号（缺活跃关系/地址/凭据明确离线，配置地址不授予信任）；退避 1/2/4/8/16/30 秒 + 0～20% 抖动并截断 30 秒、轮换失败地址；双 active 以 node_id 字典序较小端发起会话为准，同向重复保留已 Ready 会话，旧代际与已退役驱动事件隔离；Ready 后每 30 秒发送 `session.heartbeat`，重复/乱序/旧代际不刷新 90 秒 TTL，过期关闭失活会话、置 offline 并按退避重连；停止、撤销最后一条边及永久协议不兼容取消拨号/退避/握手，停机预算内 join，停止后迟到会话被关闭且无新拨号；`peer_lifecycle` 覆盖真实 SSH 传输下的 active/passive、TTL 过期重连、双 active 收敛、同向重复、停止迟到连接与指纹 pin 正反例；`network_recovery` 覆盖换址后旧会话失效（真实 `NodeManager::node_address_set` 入口）、换址时并存的在途旧地址握手（受控握手暂停/释放：立即改拨新地址不等握手超时、旧路径连接归零、迟到旧握手不能安装或替换会话、无多余重试）、双 active 收敛后仅余一条存活传输连接且不抖动、对端两次离线时的退避增长/上限与恢复、以及退避窗口与在途拨号被撤销后不再拨号。
- CAB-005 运行时初始化：home 解析/私有目录布局、`config.toml` 模板创建与校验、日志、身份加载/首次创建、SQLite 打开与迁移、`services/` 加载与路由源创建、节点入网监听启动与停止释放；启动失败（含入网端口冲突）清理自有资源并保留既有数据。
- CAB-009 节点邀请与入网：申请端正常换新在同一 SQLite 事务保存逐边替换历史（旧操作/边 superseded+墓碑、关系切换新 grant/operation 与 epoch 递增，仅重叠方向替换，反向边不变；保留已有 revoked/expired 墓碑及终态；事务失败整体回滚可由同邀请恢复重试）；申请端未绑定操作首次发送前持久化（operation ID、不可重放邀请摘要、mode/offered grant id/address/pin）；同邀请摘要有效期内重试复用原 ID（prepared 丢应答可续办）；同一邀请的并发 `link` 由 `NodeManager.link_gate` 单飞串行化（查找/新建本地操作与签发端往返处于同一临界区），并发重复加入只有一个请求提交、其余观察到既有记录并返回冲突，不产生第二条本地操作或重复授权；取锁容忍毒化使一次失败或崩溃不会阻塞后续其他邀请的加入（不同邀请并发时串行推进、均只授权一次）；已绑定过期走受限恢复，未绑定过期终止 expired 不激活，不同邀请摘要（同模式/跨模式）新建操作且禁止旧结果顶替，参数冲突/终态重放返回冲突；单边撤销/重建与旧结果隔离（撤销边 revoked+墓碑、反向边 active；重建用新 grant_id 不影响反向边/epoch；旧结果对墓碑 grant 或终态操作声明 committed 时原子拒绝 Conflict，旧授权不复活并跨重启保持，矩阵 R2 本地持久化/恢复）；受限恢复错误 ID/公钥统一拒绝（`identity_mismatch`）与按公钥固定窗口限流（默认 5 次/60 秒，成功清零、窗口恢复、其他公钥不受牵连、失败无授权残留）；`enrollment` 引擎（邀请哈希、绑定、准备/确认、恢复、单边/双向 unlink、墓碑、并发绑定单事务）、`node` 管理器与受限 SSH 入网监听（初始 keyboard-interactive 绑定、过期后 bound-key publickey 恢复、单受限通道隔离）、管理协议 `invite/link/unlink`（1.0 全集）、双平台/双机自检及迁移/并发/丢应答重启恢复测试。
- CAB-006 管理面：本机端点绑定、管理协议 1.0 请求分派（`ping`/`status`）、未知/畸形/版本不兼容错误响应、单连接多请求、64 KiB 响应出口与错误短消息回退。
- CAB-007 服务注册：严格 TOML 导入、组/条目/上游/健康检查校验、组 ID 跨平台规则、提交锁串行化、候选完整快照校验（含 `service_list`/`service_show` 真实编码 ≤64 KiB 预校验）、原子文件持久化、版本推进、不可变快照发布、有界通知队列（容量 32）、`reload_required` 外部修改检测、`reload` 全量校验、重启恢复（版本从 0 重新计数）。
- CAB-004/CAB-005 SQLite 持久化基础：`directory_snapshots` 表、目录快照事务替换/读取/删除、完整 v1 单步建库契约校验与识别预检（基线重置后无逐版迁移路径）。
- CAB-008 网关接入：`RegistryRouteSource` 快照消费与通知恢复；`[daemon].gateway` 配置；专用线程启动握手与真实地址日志发现；真实进程默认/自定义/IPv6/端口 0 启动；端口占用、管理端点冲突、非法配置、日志打开失败的失败清理；SIGINT/SIGTERM 分阶段关闭、在途排空/有界中止、任务归零与日志偏序；阻塞管理残帧与网关线程 panic 的同生产核心子进程场景；`nexcab` CLI 真实 E2E。
- P5 CAB-008/014 访问认证：`[gateway_auth]` 配置校验（fail closed）与两种布局正交解析；`GatewayTokenStore` 配置驱动凭据存储（无进程内运行期撤销集，撤销为改配置并重启）；`GatewayService::spawn` 可选注入 `CredentialValidator`；`tests/gateway_auth_e2e.rs` 真实进程验证：管理 IPC `status` RPC 就绪（非 socket 存在/固定等待）、缺失/错误凭据统一 401、有效凭据 token→cookie、keep-alive 复用重验、日志无凭据、关闭后退出 0、默认关闭不变、非法配置绑定前拒绝。
- 网络切换与连接恢复：本地换址提交后旧 Ready 会话即失效并立即向新地址重建，换址时并存的在途旧地址拨号/握手随之取消且迟到事件不能安装或影响重试，双 active 最终仅保留字典序较小端发起的那一条传输连接且不抖动，对端离线期间按住配置退避增长重试并在对端回到同一地址后恢复（会话关闭后从基础延迟重新计时），退避窗口内或在途拨号/握手期间撤销最后一条边即取消待重试并停止一切新拨号；`network_recovery` 用真实 SSH 环回、计数代理与受控握手门控覆盖，Windows 实机验证另行安排。
- 统一 daemon 配置与双栈监听：新 `[daemon]` 六项 schema 与默认值（name=系统主机名、port=5022、listen=[] 全 IPv4/IPv6、mode=active、gateway=127.0.0.1:5080、tcp_pool=[50000,50999] 仅校验）；首次缺文件写入带英文注释的 `[daemon]` 模板且永不覆盖既有文件；legacy `[node]`/`[node.peers]` 与旧占位模板保留原行为与地址并记录迁移提示（原 legacy `[gateway]` 表已剔除并忽略），混配/未知字段/非法值清晰报错；SSH 监听按计划绑定独立 IPv4/IPv6（`IPV6_V6ONLY`）套接字，默认双栈单栈降级、显式绑定失败/冲突报错并关闭已绑部分 socket；Gateway 显式非回环启动写安全警告不修改防火墙；新 schema 无 `node.peers`，active 模式复用入网持久地址与信任校验并验证重启重连。
- 身份与日志安全：Ed25519 密钥不覆盖首次创建、Unix 权限位校验、Windows 身份目录/密钥受保护 DACL 与复用前校验（不可信或无法判定则拒绝启动，不静默替换身份）、`Debug` 不含私钥、日志 PEM 脱敏与单行化。
- 生命周期注入回归：`StopCoordinator` 共享 T0/首因/失败位/并发首次停止、期限算术与到点边界、线程展开守卫、`cfg(test)` panic 捕获、ready 接收端丢失、阻塞残帧唤醒、异步 join 分类与最终收齐超限诊断。
- 管理协议 1.0 TCP 映射管理：`tcp_mapping_list`/`show`/`set_port`/`set_auto` 分派与固定安全消息、目标分类（`invalid_tcp_request`/`tcp_target_not_found`/`tcp_target_not_tcp_port`）、有界映射命令通道（容量 16，查询只读、变更与目录刷新串行；worker 按 stop > command > refresh 选择且命令后合并刷新，持续就绪的查询队列不饿死目录更新）、手动指定端口与恢复自动（绑定先于事务、监听器替换、提交后对已知 `unallocated` 行有界重试）、运行时/启动/节点监听接线与停止时通道关闭、网关 `/tcp/node:` 解析器（复用 `entry_ready` 门禁）；真实双 daemon 管理用例见 `tests/tcp_daemon_e2e.rs`。

## 部分实现 / 原型 / 未实现项

- **节点侧已实现（CAB-010）**：复用现有节点 SSH 监听（`[daemon]` 的 `port`/`listen` 或 legacy `[node] listen`）的受限入网/恢复隔离与 Ready 角色移交；控制流 `hello` + `session.ready` 节点协议 1.0 握手、身份与版本校验（`session.ready` 主版本必须为 1，否则关闭会话）、10 秒总限时、generation 代际围栏、重复/乱序心跳丢弃并按代际记录、Ready 后业务流按 `service.invoke` 分类（违反流仅关闭该流）。
- **节点侧已实现（CAB-011）**：`peer` 模块按 peer 管理连接（见“节点对端连接”）；`SessionHub` 保留为 CAB-010 测试用占位消费者，daemon 监听路径已改为 `PeerManager`。离线状态由 `PeerManager::status` 暴露，并经管理面只读节点诊断（1.0 全集 `node_list`/`node_show`，见 `src/node/status.rs`）提供给 CLI：仅列有效入网关系节点，缺 worker 报 `unavailable`，恢复在线清除旧原因；不含地址/pin/密钥/令牌/原始错误，不改变连接生命周期。对端拨号地址维护（1.0 全集，`src/node/addresses.rs`）列出有效地址、原子写入/清除本地覆盖（`peer_dial_addresses`，完整 v1 schema 的组成部分）并仅在校验与提交成功后触发 `refresh_peer`；`node_address_clear` 在删除提交前先解析恢复后的默认视图，预读失败保留原覆盖行、返回固定 `internal` 且不刷新；写失败时内存派生视图与磁盘旧覆盖保持不变，入网关系/公钥/pin/操作元数据不被改写，拨号凭据仍绑定入网身份。任何使该 peer 最后一条 `active` 边失效的路径（本地 `unlink`/远端 `relation.revoke` 经 `revoke_relation_edge`、恢复状态 `applicant_apply_status`/`applicant_apply_recovered_status`、`applicant_reject_pending`、`expire_pending`、`applicant_prepare_pending`/`applicant_record_response`/`applicant_prepare_pending_associated` 的 active→pending 降级）都在同一事务内经 `clear_override_if_no_active_relation` 删除本地覆盖；部分撤销或仍有其他 active 边时保留覆盖。清理 `DELETE` 失败则关系、操作状态、墓碑与覆盖一起回滚；撤销与地址更新串行且不残留覆盖行。`NodeManager` 通过 `with_configured_peers` 携带 legacy `[node.peers]` 地址以便列表与 `StorePeerDirectory` 使用同一有效地址序列。
- **节点侧已实现（CAB-012）**：`directory_sync` 模块的发布/缓存协调与 v3 三表（owner 发布、consumer 水位与投影）；`PeerManager` 在每个 Ready 代际拉取全量快照并在同一业务流上响应授权 `directory.sync`；运行时启动时从当前 TOML 重建发布，服务变更/重载与管理面 `unlink` 同步刷新发布/撤销缓存。consumer 缓存经 `SyncStatus`/`projection` 供健康任务与 `invoke` 入口路由消费，尚未通过 HTTP `/api/directory/{node_ref}` 暴露；跨节点 `service.invoke` 准入与转发见下文 CAB-014 条目。
- **节点侧已实现（CAB-013）**：`health` 模块的仅展示健康视图、报告受理/过期、主动 HTTP/TCP 探针（独立线程与有界并发）与 `PeerManager` 授权收发；`HealthView` 仅通过 daemon 内部 API 与 `health:` 日志暴露，管理面/CLI 查询视图与远程目录 HTTP 展示未实现；被动转发结果未接入；`health.report` 不刷新节点存活 TTL，也不改变目录版本/路由/授权。
- **跨节点网关（CAB-014）**：`invoke` 模块的 `InvocationCoordinator` 提供入口 `/api/node:{node_ref}` 路由（`RemoteNodeRouter`）与 owner 准入/流式通道：owner 按当前代际、inbound `(grant_id, epoch)` 与当前登记项（必须 `shared`）重验后返回一次性 `service.accept`/`service.reject`，随后仅传输 HTTP/1.1 字节并复用 `nexcab-gateway` 转发管线；预算默认每服务在途 16、全局 128，每服务排队 16、全局 128，排队截止 1 秒；排队计数由 RAII 票据在取消/超时/会话中止时幂等清理；已排队等待者获准前先检查截止（调度延迟导致截止后恢复时拒绝迟到许可，立即准入不受影响）；取得许可后再次核验当前代际、inbound 授权与当前登记项（排队期间改 local/移除/撤销即拒绝并释放许可），lease 释放幂等。健康视图不参与准入；owner 上游连接超时默认 5 秒、无进展超时默认 60 秒（发头前 504、发头后仅断流、持续 SSE 不误杀，均释放 lease 与许可且不重试）；撤销宽限期见边界文档。P5 WebSocket 扩展：会话协商 `websocket:1` 后，业务流分类器识别 `ws:` 前缀 + `upgrade:"websocket"` 的 WS 线形式 `service.invoke`（未协商会话收到该形式不写应答帧直接关闭）；owner 对 WS 形式调用独立准入（当前代际 + inbound `(grant_id, epoch)` + 当前登记项 + 条目 `ws` 策略，缺策略回 `not_implemented`，入口映射 501），准入后写 `service.accept {upgrade:"websocket"}` 显式确认，再复用 `nexcab-gateway` 的 owner WS 流处理（握手校验、Origin/子协议策略、上游 `101` 校验后提交、有界透明中继）；入口路由对 WS 升级候选经 `open_service_ws` 打开通道（会话未协商时 501，普通调用零字节）；普通调用只接受 `upgrade` 缺失的 `service.accept`，收到带 `upgrade` 的 accept 视为协议错误（fail closed）。WS 上游握手期限（10 秒，`WS_UPSTREAM_HANDSHAKE_TIMEOUT`）是 W0 §6 的独立 WS 握手限额，与上述 owner 节点连接期限（5 秒）不同，两者不可互换；WS 上游拨号复用 https 拨号语义（`https://` 条目经 OS 信任 TLS 拨号）。
- **TCP 转发引擎（节点协议 1.0，P4）**：`tcp::forward::TcpCoordinator` 实现 owner 侧 `tcp.open` 准入（5.0 协议门禁、5.1 会话代际、5.2 inbound `grant_id`/epoch/撤销围栏、5.3–5.5 当前登记快照条目/类型/`shared` 可见性、5.6 每服务 16 / 全局 128 无排队预算、5.7 锁外回环上游拨号与 `connect_timeout`）、准入段与事件段共用跨全部 peer 的同一把准入锁、lease 在应答写入前登记且通道关闭后恰好释放一次、`tcp.accept`/`tcp.reject` 单次应答受 `reply_write_timeout` 与捕获宽限截止 `min(当前+reply_write_timeout, t0+grace)` 约束（写窗口为 0 时不发起写入）、`publish_inbound_revocation`/`publish_entry_change` 捕获与 `force_cancel_captured` 强制取消；字节流阶段每方向缓冲恒 ≤64 KiB（`TcpLimits::normalized` 与 `copy` 双重 clamp，写阻塞即停读，反压不丢不乱序）、干净 EOF 经写半部关闭传播 FIN/EOF 保留反向传输、错误/取消/会话关闭停止双方向。**关闭原因按角色与 SSH 通道事件确定，不使用进度猜测或排空计时**：入口侧为正常关闭方（两侧方向完成后才关闭通道），仅在 `copy_bidirectional_guarded` 返回 `Completed`（双向复制成功且本地客户端排空完成）后、丢弃通道前发送协商的**同通道完成标记**（SSH client 侧 `"signal"`+保留名 `nexcab-tcp-complete`，SSH server 侧 `"exit-status"`+保留值 `0x4E435443`；标准通道请求，不写入原始字节流、不占窗口）；标记发送失败按中止处理；任意非 `Completed` 路径不发送标记。owner 侧正常完成后保持通道与 lease 直至入口关闭后才释放；owner 在入口仍在复制时关闭通道一律视为中止，入口立即停止双方向并释放；owner 侧收到入口关闭时，**仅当三条件同时成立**才视为优雅关闭——对端已发 CHANNEL_EOF（`peer_eof_seen`）**且** owner 自己写入通道的方向已实际完成 `shutdown` 发送 EOF（原子标志）**且** 已确认对端在本通道 EOF 之后、关闭之前发送的完成标记（`peer_completion_confirmed`；提前/EOF 前/其他通道/关闭后标记一律无效）——此时停止写入已关通道方向并无限期排空已交付给上游的字节（暂停/慢读不丢尾字节）；其余情形（无对端 EOF、本端未发 EOF、或缺完成标记，含入口在双方 EOF 后中止）一律视为中止并立即停止双方向。TCP 门禁要求协商主版本为 1、`tcp:1` 且 `tcp.complete:1`；缺失 `tcp.complete` 时开通道前禁用 TCP（混版不建立依赖未协商完成标记的隧道）。**已知限制（R7 探针，待裁定）**：同会话数据通道在 4/8 MB 未读方向发生队头阻塞时，关闭该通道后对端仍在途的 WINDOW_ADJUST 会使 russh `WrongChannel` 终止整个 SSH 会话（重连导致看似 3s 归零但同会话复用失败）；需带外控制连接或关闭握手方案，详见 R7 检查点报告。入口侧 `serve_local_connection` 先过 `entry_ready` 层（主版本 1 且 `tcp:1`+`tcp.complete:1`、会话代际、outbound 授权、owner 目录投影共享 `tcp_port` 条目与调用方提供的映射 `active`），失败不打开通道不发帧，`establish_timeout` 覆盖开流等待、`tcp.open` 写出与单次应答读取，超时后迟到的流直接关闭且不发送 `tcp.open`，`tcp.reject` 立即关闭本地连接并记录拒绝码（拒绝记录为有界环形集合，上限 `MAX_ENTRY_REJECTION_RECORDS=64`）；`tcp.complete` 能力未协商时 `entry_ready` 返回 `ProtocolNotReady` 且不打开通道；`on_session_closed` 取消该代际入口隧道并释放许可。入口已接入本机监听器、撤销事件发布与 `/tcp/` 跳转解析；生产节点握手声明节点协议 1.0 与 `websocket:[1]`，装配 TCP 后端时追加 `tcp:[1]`、`tcp.complete:[1]`（通用 `HandshakeConfig::new` 默认 1.0 且能力为空）；`PeerManager::attach_tcp`/`open_stream`、会话分类 `SessionEvent::TcpStream`、`crates/protocol` 的 1.0 codec 与 `crates/transport` 的通道 EOF/完全关闭跟踪已就绪。
- **节点侧已实现**：TCP 映射、监听与转发的生产接线（CAB-016）及映射管理（管理协议 1.0）、CLI 命令、`/tcp/` 跳转入口；Windows 实机与跨机阶段验收待完成。CAB-015 已实现撤销协调、`relation.revoke` 控制流通知、在途 lease 捕获与 t0+5 秒宽限强制取消（`daemon::invoke`）、撤销提交递增 epoch 与提交失败回滚（`daemon::enrollment`/`node`/`peer`/`session`）。
- **SQLite 为完整 v1（`SCHEMA_VERSION = 1`、`APPLICATION_ID` 识别）**：单步建库 12 表，包含 `local_identity`、目录快照、入网/关系五表、目录同步三表（`local_directory_publications`、`remote_directory_watermarks`、`remote_directory_projections`）、本地拨号地址覆盖表（`peer_dial_addresses`）与持久 TCP 映射表（`tcp_mappings`），无逐版迁移路径；CAB-015 已实现远端撤销通知（`relation.revoke`，控制流消息）、提交内 epoch 递增、在途 lease 捕获与 t0+5 秒宽限强制取消，以及提交失败回滚与 `unlink.notify` 拒绝规则。
- **网关范围**：`nexcabd` 仅绑定回环明文 HTTP/1.0/1.1 监听，无入站 TLS 终止、HTTP/2、健康状态拦截或压缩变换；上游转发支持 `http://` 与 `https://`（后者经 `nexcab-gateway` 的 `tls` 模块 TLS 拨号，信任根来自 OS 信任库）；WebSocket/Upgrade 数据面由 `nexcab-gateway` 内置接线提供（本机条目与跨节点升级，见 P5 条目）；`/api/node:` 路由因已注入 `InvocationCoordinator` 而启用（CAB-014）、`/api/directory/{node_ref}` 返回 404；不按请求做 SQLite 查询（转发只读快照）。入站凭据校验（P5 CAB-008/014 访问认证）默认关闭；开启后凭据为配置驱动（无进程内运行期撤销集），撤销经改配置并重启生效；管理面撤销命令与凭据签发/轮换工具尚未提供；401 质询方案未定义。本机 WebSocket 会话登记在网关 `WsEntrySessions` 表，启动时（`app::startup`）在网关启动前把该表接到 `ServiceRegistry`（`attach_ws_sessions`）：每次登记提交发布新快照后，登记项被删除/禁用/改私有/撤下 WebSocket 策略时关闭对应本机会话双端（裁决 D，best-effort 1001 Close），仍启用/共享/HTTP/启用了 WS 的条目（如仅改上游）保留会话；owner 侧跨节点 WS 会话同样登记在该表（`InvocationCoordinator::attach_ws_sessions` 在启动时接到同一张表），登记提交关闭对应双端（裁决 D 跨节点：握手在途取消、不提交 `101`，已提交会话 best-effort 1001 Close），并叠加 lease/撤销机制管理。真实双进程端到端见 `tests/ws_local_e2e.rs`（本机）与 `tests/ws_cross_daemon_e2e.rs`（跨节点，真实 russh SSH 通道）。
- **通知队列**：`enqueued` 仅表示提示进入有界队列，不承诺逐条消费；当前生产消费方是 `RegistryRouteSource`，其他模块尚未接入；`queue_full`/`receiver_closed` 不阻塞提交、不回滚。
- **Windows**：控制台信号驱动的优雅停止依赖已附加的控制台；无控制台启动明确报错并非零退出，需附加控制台运行；关闭窗口/注销/关机事件不提供优雅停止保证；部分 Unix 专属集成测试在 Windows 为空测试，管理/停止矩阵由原生探针覆盖；Windows 目录/密钥 DACL 校验对已存在的宽权限对象只拒绝不修复，`SYSTEM`/`Administrators` 视为可信受托人。
- **故障注入边界**：真实 OS accept 错误注入、真实进程阻塞残帧+线程 panic 端到端（生产核心组合已有 `cfg(test)` 子进程测试，非真实 OS 故障注入）、OS 线程创建失败、tokio runtime 构建失败、绑定握手后日志刷新失败、真实墙钟延迟/超限注入、真实双顺序竞态、人为永久阻塞同步 I/O/DNS/日志/SQLite/join、panic=abort/双 panic/强杀不保证优雅退出。
- **持久性边界**：文件安装是提交点，安装后进程在回复前退出可能已生效但未回复；临时清理与 Unix 目录同步尽力而为、错误忽略，Windows 无目录同步；不保证断电原子性；外部直接编辑文件不自动热加载，`enable/disable`、`update`、`remove` 检测目标文件外部变化并返回 `reload_required`，不锁外部编辑器；快照版本为进程内序号，重启归零；文件安装/读取存在固有竞态。
- 安装、卸载与服务控制由随包平台入口和系统组件协调。显式离线升级与隔离恢复由随包原生维护进程执行。

## 测试

`cargo test --locked -p nexcab-daemon`

## 已知限制

- **文件系统与路径**：短 `TMPDIR`/107 字节 Unix socket 路径限制、断电/目录同步未验证、外部编辑与文件安装竞态未锁、临时 `.tmp` 残留不导入、Windows 无目录同步。
- **HTTP 网关边界**：`[daemon]` 默认回环 `127.0.0.1:5080`（原 legacy `[gateway]` 表已剔除并忽略），允许显式非回环地址（启动 WARN 说明访问范围与远端服务暴露风险、不改防火墙），端口 0 请求临时端口；入站仅明文 HTTP/1.0/1.1、无入站 TLS 终止/HTTP2/健康拦截/远程目录/TCP 转发/吞吐或长稳测量；WebSocket/Upgrade 数据面与跨节点升级已实现（P5，见已实现功能）；上游 `https://` TLS 拨号已支持（见 `nexcab-gateway` 的 `tls` 模块）。
- **生命周期与资源**：进程停止以 T0+200ms 为共享总截止（网关排空、节点/探针线程 join、管理端点与存储/日志关闭线程共用；组件等待预留 50ms、存储关闭等待预留 20ms 进程退出），超时线程（`health-probe`、`node-listener`、`storage-close`）被 detach 并在最终预算摘要报告未收齐线程、清理错误与 `log_sync_incomplete`，退出 1；正常存储/日志关闭在预算内完成并干净退出 0。已确认 SQLite 写入在事务 commit（`journal_mode=delete`、`synchronous=FULL` 实测）同步完成后返回，不依赖关闭动作；慢关闭下日志 `sync_all` 可能未完成（已写行保留）。阻塞的同步 I/O、DNS 或长事务仍可能影响其他阶段计时；不承诺 panic=abort/双 panic/强杀下优雅退出；排空截止后未完成任务会被 abort（记录诊断且退出 1），不保证其副作用回滚。
- **认证与信任**：管理面仅依赖本机 IPC 用户边界，无管理令牌；节点身份私钥以 OpenSSH PEM 明文存储，依赖文件/目录权限（Unix `0600`/`0700`；Windows 身份目录受保护仅属主 DACL，`SYSTEM`/`Administrators` 可信）；节点会话使用 Ed25519 公钥认证与已绑定公钥/指纹 pin，配置/`[node.peers]` 地址不授予信任；不提供 TLS 之上的额外节点加密。
- **配置与通知**：`config.toml` 新 schema 为 `[daemon]` 六项（name、port=5022、listen=[] 双栈、mode=active、gateway=127.0.0.1:5080、tcp_pool=[50000,50999] 作为 TCP 映射自动分配候选池）；legacy `[node]`/`[node.peers]` 与旧占位文件保留原默认值与地址并记录迁移提示（原 legacy `[gateway]` 表已剔除并忽略）；未知根键被忽略且不回写，未知已知表字段/混配/非法值导致启动失败退出 1；单栈宿主降级路径通过原生错误码注入回归（Linux strace 注入 `EAFNOSUPPORT` 后默认双栈降级为 IPv4 可连接并可停止，以及 transport 绑定流程单测覆盖单族成功、两族失败、显式失败与端口冲突释放），未在真实无 IPv6 内核/宿主实跑；端口池用于 TCP 映射自动分配与回环监听（手动指定端口可在池外）；对端连接时序（30s/90s、退避 1/2/4/8/16/30s）当前为内置默认值，未开放 `config.toml` 配置；服务配置无自动热加载；通知为有界尽力提示；快照版本重启归零，不代表跨节点目录同步版本。
- **服务边界**：本地服务不写 SQLite；`health_check` 由 CAB-013 主动探针用于仅展示状态（不拦截请求，未接入被动转发结果）；`tcp_port` 条目已接入回环监听/转发与映射管理（管理协议 1.0）；单帧 64 KiB 限制约束服务 TOML 与查询响应大小；超长错误诊断仅保留错误码与固定短消息。

## 相关文档

- [快速开始](../../README.md)
- [本机管理协议](../../docs/api/2026-12-14-本机管理协议.md)
- [本机 HTTP 网关协议](../../docs/api/2026-12-14-本机HTTP网关协议.md)
- [核心系统设计书](../../docs/architecture/2026-12-11-nexcab-核心系统设计书.md)
- [能力与目标](../../docs/development/2026-12-14-NexCab开发计划.md)
- [双平台验收矩阵](../../docs/development/2026-12-14-双平台验收矩阵.md)
- [CAB-008 监听契约](../../docs/architecture/2026-12-14-本机HTTP监听契约.md)
- [CAB-008 停止与线程退出协调方案](../../docs/architecture/2026-12-14-停止与线程退出协调方案.md)
- [运行目录与声明式服务配置决策](../../.agents/notes/decisions/2026-12-14-运行目录与声明式服务配置.md)
- [服务注册提交与通知语义决策](../../.agents/notes/decisions/2026-12-14-服务注册提交与通知语义.md)
- [HTTP 网关路径与映射契约](../../.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md)
- [Windows 管理管道权限决策](../../.agents/notes/decisions/2026-12-14-Windows管理管道权限.md)
