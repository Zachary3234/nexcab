# 测试与验收

按改动涉及的用户路径选择定向回归。以[仓库验证要求](../AGENTS.md#目录与验证)和 [CI](../.github/workflows/ci.yml)核对集成检查。以下场景用于核验候选行为，平台和输入范围以实际执行记录为准。

## 一键验证

在仓库根执行 `npm run verify` 做日常综合检查。推送前，在同一候选的 Linux 和 Windows 环境中分别执行 `npm run verify -- --full`。宿主需要 Node.js 20 或更新版本、npm 和 Git。默认、`--full`、`--docs` 需要先运行 `npm ci --ignore-scripts --no-audit --no-fund` 安装锁定依赖，并使用 Node.js 20.19 或更新版本。Linux 的 `--full` 使用非 root 用户，宿主 Node.js 需为 22.15 或更新版本并提供 `module.registerHooks`。推荐使用 CI 固定的 Node.js 24.21.0。Windows 的 Rust 验证从 x64 Visual Studio 开发终端运行。[原生开发环境](../scripts/build/README.md#原生开发环境)

| 命令 | 覆盖范围 |
| --- | --- |
| `npm run verify` | 本平台 Rust 验证，以及文档、程序版本、验证入口和 russh 准备检查。 |
| `npm run verify -- --full` | 增加文档检查器回归和 CI 平台回归。Linux 运行归档、打包、升级、构建入口、版本、发布、工作流及提交消息校验器回归。Windows 构建静态 CRT 调试程序并运行原生归档回归。 |
| `npm run verify -- --rust` | russh 准备、`cargo fmt`、锁定的工作区 `check`、Clippy、`build` 和 Rust 白名单。 |
| `npm run verify -- --docs` | 文档检查及其回归。文档检查读取 Git 索引，纳入本次文档修改后再核验。 |
| `npm run verify -- --build-only` | 按平台构建入口生成并核对两个开发程序。 |

默认构建本平台。Linux 原生预检发现工具缺失或版本不符时，Rust 验证回退到预建的 `linux-verify` 镜像。Windows 无可用原生工具链时，Rust 验证报错，可显式使用 `--build-only` 走构建入口。编译、检查或测试失败时停止在当前步骤。[容器环境](../scripts/build/README.md#容器环境)

`--platform linux` 和 `--platform windows` 可明确指定目标。指定其他平台时自动进入 `--build-only`。例如在 Linux 上运行 `npm run verify -- --platform windows`，使用 `windows-gnu` 构建并静态核对 PE。在 Windows 上指定 `--platform linux` 使用 `linux-musl` 容器构建。`--full`、`--rust` 和 `--docs` 只接受本机平台。

使用 `--offline` 前备齐所选环境的依赖和镜像。日志写入 `target/verify/run-*/run.log`，终端显示步骤和实际日志路径，首次失败时显示日志末尾并返回非零状态。提交消息范围检查仍由 Git 检查脚本和 CI 单独执行，实机验收及正式制品见对应入口。[离线准备](../scripts/build/README.md#离线准备)

## 托管 CI

[CI](../.github/workflows/ci.yml)在推送 `main` 和拉取请求时运行。提交消息任务同时验证文档。Ubuntu 和 Windows 均执行锁定的工作区 `check`、Clippy、构建、版本检查及 Rust 白名单。格式检查只在主 Ubuntu 任务执行。Windows 单独构建静态 CRT 调试程序作原生归档验证。

两项 Ubuntu 任务在独立运行器上并行跑完[升级与恢复场景](upgrade/README.md#linux-ci-构建配方)，各自串行运行分配的场景。主 Ubuntu 任务复用同一次锁定构建作版本、打包和升级测试。每次 CI 运行只读仓库且不上传工件。正式标签以目标提交最新一次 `main` 推送的整次 CI 成功为依据。[正式发布核对](../scripts/release/README.md#正式发布核对)

## 定向回归

在仓库根执行。直接调用 Cargo 前按[手工 Cargo 构建](../scripts/build/README.md#手工-cargo-与定向回归)完成 russh 准备。运行 Node.js 脚本测试前按[工具依赖说明](../scripts/build/README.md#nodejs-工具依赖)安装锁定依赖。

| 改动范围 | 入口 |
| --- | --- |
| Rust 用户与协议行为 | 从 [Rust 白名单](../scripts/checks/rust-tests.js)选择组合，保留 crate、目标、过滤条件和线程数。完整白名单用 `node scripts/checks/rust-tests.js`，已备齐 Cargo 依赖可加 `--offline`。脚本遇错即停，分别记录已执行、跳过和未执行的目标。全工作区测试会运行白名单外场景。 |
| 构建、打包与归档 | `npm run test-prepare` 检查 russh 准备，`npm run test-build` 覆盖原生与容器入口、二进制检查和输出，`npm run test-packaging` 检查打包，`npm run test-archives` 检查归档及 Windows 原生解包。Windows 专项需要[当前静态 CRT 调试程序](../scripts/build/README.md#手工-cargo-与定向回归)，在其他平台跳过。 |
| 安装、升级与恢复 | Linux 用 `npm run test-upgrade`，准备 Node.js 22.14 或更新版本，见[升级测试](upgrade/README.md)。Windows 用 `npm run test-archives` 测原生解包。[Windows 原生工具](windows-validation/README.md)验证包装器与隔离进程，真实原生包的安装、维护与 SCM 注册另按[用户路径验收](#用户路径验收)和[故障场景与恢复](#故障场景与恢复)核对。 |
| 文档与提交消息 | `node scripts/checks/docs.js` 从 Git 暂存区校验文档，核对索引中包含本次被测修改。检查器改动用 `npm run test-docs`，提交消息检查改动用 `./tests/checks/test-commit-messages.sh`。 |
| 版本、工作流及发布工具 | 按改动用 `npm run test-versions`、`npm run test-workflows`、`npm run test-release`。版本与离线验包回归、工作流夹具及实际托管核对分别记录。正式标签触发、规则生效、原生构建、离线验包与匿名回读见[发布说明](../scripts/release/README.md)。 |
| 资源观测与适配验证 | [Linux 双节点稳定性探针](stability/README.md)覆盖回环负载和部分故障。[Hyper 独立适配原型](hyper-adapter/README.md)覆盖原型及前置适配校验。 |

所有 npm 入口见 [package.json](../package.json)。修改管理与节点协议时，核对[协议样本](../docs/protocols/samples/README.md)及实际到达的拒绝或协商层。样本框架与自动回归共同覆盖形状和错误出口。

## 用户路径验收

隔离进程使用各自的私有 home、管理端点、身份和空闲端口。按[配置说明](../crates/daemon/README.md)显式限定地址，注意空节点监听列表会绑定所有接口。实机应核对默认节点端口 5022、回环网关 5080、回环 TCP 池 50000–50999，以及用例所需的显式绑定和防火墙连通性。就绪同时由本次进程的监听日志和实际 `nexcab status` 确认。

跨平台核对用同一候选在 Windows 和 Linux 双机直连，互换主动和被动角色。混版标记两端版本。来源隔离和同名服务用第三节点。HTTP 夹具记录完整目标和分段响应，TCP 夹具核对字节和连接生命周期。按实际路径确认如下结果。

| 用户路径 | 证据与通过条件 | 测试入口 |
| --- | --- | --- |
| 启动与管理 | 默认网关绑定回环，显式非回环记录访问警告，伪造转发头无法提升权限。IPv4、IPv6、端口冲突、原型配置、非法值分别核对。配置拒绝须在启动监听前退出并保留原件。Windows 管道用属主和另一普通账户验证允许及拒绝。核对两个程序的版本、管理返回的版本和 schema 值。 | [配置与重连](../crates/daemon/tests/daemon_config_e2e.rs)、[生命周期](../crates/daemon/tests/runtime_lifecycle.rs)、[管理 IPC](../crates/daemon/tests/admin_ipc.rs)、[Windows 工具](windows-validation/README.md) |
| 入网、重连与能力 | 单向和双向授权独立核对。被动端不主动拨号，主动端合并重试且有界退避，停止后无新拨号。断线或旧连接失活后收敛为唯一 Ready，再测双向实际调用。心跳独立延续 TTL，停止心跳至超时后离线，重连允许等版快照恢复。生产 TCP 需要同时协商 `tcp:1`、`tcp.complete:1`。无共同能力时停用对应能力，普通 HTTP 保持可用。核心主版本不兼容时拒绝会话。 | [节点通信与服务协作](../docs/architecture/2026-12-17-节点通信与服务协作.md)、[TCP 协议回归](../crates/protocol/tests/tcp_protocol.rs)、[双实例重连](../crates/daemon/tests/daemon_config_e2e.rs) |
| 节点引用与目录 | 以完整 ID、4 位和 63 位小写十六进制前缀、显示名及本地别名引用同一节点，结果应一致。多个 ID 匹配时拒绝选择、写入和转发。节点无服务或离线时仍保留节点显示，别名改名或清除后即时反映，重启及隔离恢复保留本地原拼写。链路 A→B→C 中 A 看不到 C 或 B 的私有服务与上游，B 的空快照清空投影，重连取得最新授权快照。 | [CLI 节点命令](../crates/cli/README.md#节点管理)、[目录会话](../crates/daemon/tests/directory_sync_session.rs)、[调用准入](../crates/daemon/tests/invoke_gateway.rs) |
| 健康展示 | 探针失败、缺失或过期时业务由自身路径决定。停止健康报告时心跳仍能保持会话。健康报告按代际、授权和目录版本验证，过期或重放不能覆盖新视图，状态变化不改目录版本。关闭实际业务端口核对连接失败 502，上游自行返回的 503 与特征响应体保持原样。 | [健康报告](../crates/daemon/tests/health_reports.rs)、[跨节点调用](../crates/daemon/tests/invoke_gateway.rs) |
| HTTP 路径、准入与流式 | 测本机、跨节点和 HTTPS 的精确及前缀映射，交换冲突登记的顺序。重复查询参数和原始编码逐字核对，重叠拒绝保留原快照，保留路径不触达上游，响应按 Location 和 Server 规则处理。默认入站凭据关闭，启用时有效查询凭据换 cookie，同一 keep-alive 逐请求重验。拒绝业务时不泄露服务、不拨号、不跳转，网关凭据不进入上游、节点流、日志或错误体，业务 Authorization 保留。并发 HTTP 和 SSE 核对首段、取消、其他流、离线 503、资源饱和与许可释放。连接或无进展超时在发头前映射 504，发头后关闭流。accept 后不插入 reject，已发请求不重试。 | [HTTP 网关协议](../docs/api/2026-12-14-本机HTTP网关协议.md)、[网关和流式](../crates/gateway/tests/http_gateway.rs)、[凭据](../crates/gateway/tests/gateway_auth.rs)、[跨节点调用](../crates/daemon/tests/invoke_gateway.rs) |
| HTTPS 上游 | 用已受信任证书、未知 CA、过期、错名、握手超时和不同 ALPN 验证本机拨号与远端所属节点拨号。观察登记身份、DNS SNI 或 IP SAN、系统信任根和实际请求。失败按阶段映射且不回落明文。本机和远端都保留原始路径、查询、流式和隐藏上游的约束。 | [HTTPS 测试](../crates/gateway/tests/https_upstream.rs)、[上游与 TLS](../docs/api/2026-12-14-本机HTTP网关协议.md#上游与-tls) |
| WebSocket 与撤权 | 实际客户端核对 Origin、子协议、101 与首帧合写、文本和二进制、分片、Ping/Pong、关闭、慢读、取消及断线，同时保持普通 HTTP 和 SSE。无共同 WebSocket 能力时在打开业务流前拒绝升级，普通 HTTP 继续按协议处理。已协商时入口与所属节点独立准入。用原 Ready 会话验证同方向即时拒绝新调用、5 秒宽限期内短请求可完成、到期关闭残留流、反向及其他流可用。由单调时钟记录撤权提交、拒绝、关闭和许可回落。再授权的新代际不被旧授权通知或定时器影响。 | [WebSocket 数据面](../crates/gateway/tests/ws_local_data_plane.rs)、[双进程升级](../crates/daemon/tests/ws_cross_daemon_e2e.rs)、[撤销与在途调用](../docs/architecture/2026-12-17-节点通信与服务协作.md#撤销与在途调用) |
| TCP 映射和浏览器跳转 | 不同节点同名服务各自独立。重启端口稳定，手动改端口及恢复 auto 可见，历史端口占用有明确诊断且其余映射继续。回显核对原始字节、半关闭、撤权和监听器释放。浏览器走本机或远端 TCP 入口时，分别跳向本机上游或调用端分配的回环端口，根路径静态资源可加载。刷新不新增监听器，离线不跳转，非回环访问不误导到客户端回环或扩大监听范围。 | [映射分配](../crates/daemon/tests/tcp_mapping_allocation.rs)、[TCP 双进程](../crates/daemon/tests/tcp_daemon_e2e.rs)、[TCP 跳转](../crates/gateway/tests/tcp_entry.rs) |
| 安装、升级与恢复 | 在 Linux 和 Windows 用户环境中仅用原生包完成安装、运行、离线升级、恢复和卸载。验证配套程序、版本和原始归档摘要，保留升级账本、身份、授权、目录水位、端口及用户数据。核对维护动作不依赖 Node.js、npm、Python，完成升级后按平台验证服务启动和启用。 | [安装指南](../docs/guides/2026-12-24-首次部署与安装指南.md)、[升级测试](upgrade/README.md)、[故障场景与恢复](#故障场景与恢复) |

邀请应答丢失时核对同一公钥受限恢复、过期结算和已撤销授权的保留。仓内的请求级时间和资源断言用于核对契约。观察长稳时记录每组候选、系统、负载、样本窗口、尾延迟、错误及空闲回落，Linux 的 FD/RSS 和 Windows 的句柄/工作集分别报告。

## SQLite 并发与持久化

- 以相同数据、到达序列、预热和耐久设置对照串行基线。覆盖空闲、并发读和读写混合，单列过载、外部争用、取消与错误。分别记录诊断、网关准入、入网本地步骤、撤销、同步和 TCP 刷新。
- 核对旧读快照在提交前后保持一致，新读可见提交，读池饱和时写入仍可完成，队满、取消和中断后的许可回收。覆盖长读、慢盘、空间不足和关停冲突，观察最老快照、WAL 帧积压、实际关闭耗时和可恢复的数据状态。
- 授权变化分别核对目录读取后、绑定中、落库后、通知合并以及清理失败重启。按候选核对两平台实际 SQLite 源码标识、编译选项与 WAL 修复。连接与调度行为见[持久化契约](../docs/architecture/2026-12-24-持久化与离线维护契约.md#冷启动与在线存储)，回归入口见 [Rust 白名单](../scripts/checks/rust-tests.js)的 storage、directory 和 runtime 组合。

## 故障场景与恢复

按[离线升级操作](../docs/guides/2026-12-24-升级迁移与恢复指南.md)和[维护契约](../docs/architecture/2026-12-24-持久化与离线维护契约.md#离线升级与恢复)核对 Linux 与 Windows 候选。每项同时观察命令退出、实际服务状态、账本、原件和归属。使用[升级夹具说明](upgrade/README.md)定位仓内用例。

| 场景 | 必须观察的结果 |
| --- | --- |
| 准入与受信原件 | 降级、坏包、外部摘要失配、错平台、未知或损坏库、非法路径与归属、空间不足拒绝，既有程序、数据和备份不变。安装和升级校验并只解包本次受控归档副本，原路径在复制后被替换也无法改变使用的副本。核对成员集合、路径、大小、摘要，Windows ZIP 另核对原始成员名称和 CRC。 |
| 互斥与卷空间 | 安装、卸载、升级和恢复共用升级锁。检查 home 实例锁、并发写入拒绝、进程退出释放锁及陈旧状态接管，拒绝不改原件或账本。分别覆盖备份、程序和数据同卷／分卷，计入备份与暂存及 WAL 开销和算术溢出。停服持锁后因源库增长或目标卷空间减少重新核算，拒绝时保留已写的证据。 |
| 一致性备份 | 停服持锁且无伴生文件时接受源库，输出无伴生文件的 WAL 主库。先独立登记源基线，核对权限、身份、完整性和摘要。末级目录排他创建，目标已存在或并发出现时不覆盖，两前缀共用目标至多一方成功。备份中断、绑定或 metadata 缺失、被截断和权限或摘要失配时保留现场，不重采、不补写证据、不删除重建。切换前复验账本证据与实际备份。 |
| 迁移与配置 | DDL 事务失败、配置转换失败、结构、身份或保护表错误时退出 3，保留暂存，原件无部分变更。对每张受保护业务表逐表比对。区分源基线与迁移目标摘要，后者和迁移结果一起原子落账。 |
| 切换前阶段中断 | `preflight`、`stopped`、`backed-up`、`prepared`、`migrated` 每个断点都验证只续做证据完整的幂等步骤。声明迁移但尚无 `migrated` 结果时，即使 SQL 已提交也退出 4 转人工，暂存及原件保持，不重跑转换和计划。已有迁移结果须与冻结摘要一致。同格式替换仅在完整暂存证据下允许校验补记，有意图但仅部分产物则转人工，两者皆无才首次 prepare。切换前核对暂存程序、配置、在用配置原件、库摘要与权限，确认源库没有新写入或伴生文件。失配时退出 4，保留新库、备份和旧件。 |
| 切换进度与状态报告 | 首次改名前写入 `home/data/.nexcab-upgrade-incomplete`，提交后移除。含守卫或非 `completed` 账本时，服务启动、启用和安装的立即启用路径按操作契约拒绝。特别核对进度为 3 时缺库，直接启动 daemon 遇守卫不得创建空库或默认配置。状态查询全程不写账本、不创建或改写锁文件。缺结果证据只报 `result-unverified`，不凭旧程序清单、暂存 schema 或探测异常推断执行结果。已切换的完成报告要求落账与磁盘证据匹配。 |
| 中断后原位恢复 | 切换意图、切换中、切换后验证未完成，或证据与盘面失配时，`--recover` 退出 4 转人工且保留证据，无自动切换、回退或清理。终态 `completed`、`needs-manual`、`failed` 的再次调用只读。核对账本、程序、旧件、备份和暂存的保持。 |
| 验证失败与补记完成 | 破坏网关连通、身份或 schema 结果，核对在线伴生文件失配、停服后残留和停止未确认。失败时不回退或启动旧服务，退出 4，释放锁，保全新库、备份和人工路径。未确认停止须报告可能仍运行。若 `verified` 已记账，在线托管路径复核在线身份、伴生文件及两项摘要，临时实例路径复核确已停服、无伴生文件及主库摘要。证据相符时只补记完成，失配转人工。 |
| 隔离新根发布 | 两个全新目标一并指定。目标已存在、缺参、与当前根或源备份重叠、源备份与状态或锁目录重叠及证据失配均退出 2，原安装、账本和备份保持且不创建锁文件。额外备份文件不进入恢复目标。并发出现目标、第二次无覆盖改名失败或目录同步失败时，保留已发布和临时路径、pending 标记，禁止覆盖或回移，报告真实路径并退出 4。两次改名间中断保留未完整标记。 |
| 使用人工路径和用户数据 | 从 `needs-manual` 或原程序目录暂缺的部分切换现场，按账本人工命令恢复，验证 shell／PowerShell 对空格和字面 `$` 的转义。成功后原安装、账本、备份和部分切换现场保持，真实用户服务不被启动。隔离验证失败或停止未确认时保留临时构建、验证运行时和 `.restore-manual.json`，退出 4。实际管理、入网、HTTP 和 TCP 核对身份、授权方向、已消费邀请、已撤授权、墓碑、目录水位、固定端口和别名，测试进程干净退出。 |

退出码解释及操作者补救措施见[升级、迁移与恢复指南](../docs/guides/2026-12-24-升级迁移与恢复指南.md)。

## 平台与模拟边界

- 白名单只覆盖已批准的 Rust 组合，测试文件、探针和场景表本身不代表已执行。隔离回环、静态核对、远端隧道、原生 Windows 运行和双机直连按实际结果分别报告。
- Linux 升级夹具使用真实原生程序、SQLite、进程和文件锁，托管服务故障用例使用测试版 `systemctl`。切换断点由 Linux 单测程序的检查点触发。模拟后继包验证迁移引擎和证据处理，正式后继数据库格式的守护进程启动与业务读写要用对应版本另验。
- Windows 归档回归覆盖当前调试程序的原生解包。普通账户 ACL、SCM 凭据与服务启停、实际重启、完整离线升级和故障矩阵由平台验收核对。Linux 真实 systemd 用户管理器、设备接近满盘、连续长流与长稳、三机现场和休眠兼容也按候选单列。暂停项和未经授权的实机动作保持暂停。共享机器不做休眠试验。
- HTTPS 连接池目前为隔离核心，生产上游逐请求拨号。池内复用、隔离和故障回归对应[独立测试](../crates/gateway/tests/upstream_pool.rs)。同身份复用和跨服务、TLS 信任、登记或授权代际隔离须按实际测试范围报告。Linux 回环稳定性探针的观测范围见[探针说明](stability/README.md)。

报告候选、平台、实际命令、影响路径、首个失败和未验证项。只清理本次创建并核实归属的进程、监听和目录，保留需要人工处理的现场。
