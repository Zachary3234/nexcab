# nexcab 开发指引

NexCab 用一个本机 HTTP 地址访问多个服务，面向可信局域网。当前能力与快速开始见 [README.md](README.md)。系统职责与运行边界见[核心系统设计书](docs/architecture/2026-12-11-NexCab核心系统设计书.md)。按源码与现行契约核对能力。

## 开始任务

- 保留他人未提交的改动。授权范围和现行契约内的实现细节自行决定。缺少必要协议或需要用户裁决时，说明影响与建议，继续不依赖该决定的工作。开发协作和验证按[开发技能](.agents/skills/nexcab-develop/SKILL.md)中的行为风险分级，遵守明确指定的验收要求。
- 修改模块前阅读对应 `crates/*/README.md`；涉及接口或协议时，先核对[本机 HTTP](docs/api/2026-12-14-本机HTTP网关协议.md)、[本机管理](docs/api/2026-12-14-本机管理协议.md)、[节点协议帧](docs/protocols/2026-12-14-NexCab节点协议帧规范.md)或[协议兼容表](docs/protocols/2026-12-14-协议版本兼容表.md)中的相关契约。
- 修改产品、协议、能力、格式版本或发布相关工具前，先读[版本策略](docs/protocols/2026-12-24-版本策略.md)与[持久化与离线维护契约](docs/architecture/2026-12-24-持久化与离线维护契约.md)。普通改动沿用工作区产品号。触及受保护契约或样本时按版本策略说明影响、兼容性和验证。首发准备、仓库保护及标签放行见[受控发布流程](scripts/release/README.md)。
- 工程文档入口为 [docs/README.md](docs/README.md)，长期记录入口为 [.agents/notes/README.md](.agents/notes/README.md)。维护提案、决策、知识和归档时按 [nexcab-notes](.agents/skills/nexcab-notes/SKILL.md) 执行。
- 续接已有工作时，若 `.agents/work/` 下已有看板，先读对应条目和指定任务书，核对实际状态。新任务可直接使用会话说明，跨会话或需要留证时再落盘。需要创建或维护本机计划、任务、实施、评审与交接记录时，先读 [nexcab-work 技能](.agents/skills/nexcab-work/SKILL.md)，按需初始化并遵循其目录、忽略与记录规则；计划放 `plans/`，新会话交接放 `handoffs/`，均位于 `.agents/work/` 下。

## 目录与验证

- `crates/`：Rust workspace 的功能 crate。
- `scripts/` 按职责分为 `build/`、`checks/`、`release/` 和共享模块 `lib/`。入口见[源码构建](scripts/build/README.md)、[受控发布](scripts/release/README.md)与[定向回归](tests/README.md#定向回归)。`.githooks/` 存放本地校验钩子。
- `tests/` 存放各类回归、测试夹具和独立验证项目。升级场景与夹具集中在 `tests/upgrade/`。
- `scripts/build/packaging/` 只放随包交付的 Linux、Windows 安装维护文件与第三方声明。
- 项目语言工具链限 Rust 和 Node.js，测试、发布与内嵌脚本也遵守此约束。沿用 Bash、PowerShell 及系统原生构建工具作为平台入口。npm 开发依赖锁定精确版本，安装用 `npm ci --ignore-scripts --no-audit --no-fund`，不得让离线升级依赖开发环境。
- 按任务选择 [nexcab-build](.agents/skills/nexcab-build/SKILL.md) 处理源码构建、缓存与开发包，[nexcab-test](.agents/skills/nexcab-test/SKILL.md) 选择回归与隔离验证，[nexcab-release](.agents/skills/nexcab-release/SKILL.md) 核对版本影响与受控制品。

Rust 最低版本以 `Cargo.toml` 的 `rust-version` 为准，Node.js 基础要求以 `package.json` 为准。Linux 的 `verify --full` 要求宿主 Node.js 22.15 或更新版本并提供 `module.registerHooks`，推荐使用 CI 固定的 24.21.0。使用已有工具链，宿主依赖与临时目录遵守上级规范。

使用 [Bash 或 PowerShell 构建入口](scripts/build/README.md)时自动准备 russh。直接调用 Cargo 前先完成 `node scripts/build/prepare-russh.js`。已缓存原始归档时可加 `--offline`。

Rust 变更迭代时按影响范围做定向验证。工作区 Rust 检查用 `npm run verify -- --rust`，日常综合检查用 `npm run verify`，纯文档变更用 `npm run verify -- --docs`。推送前在最终候选的对应平台用 `npm run verify -- --full` 执行与 [.github/workflows/ci.yml](.github/workflows/ci.yml) 对应的本机回归。各模式、平台和日志见[一键验证](tests/README.md#一键验证)。

Rust 白名单只覆盖已批准的组合，保留测试目标、过滤条件和线程数。未执行的项目须单列。构建与工作流改动按范围运行 `npm run test-build`、`npm run test-workflows` 和 `npm run test-release`。

`node scripts/checks/docs.js` 从 **Git 暂存区**核对文档，检查前确认索引已包含本次修改。[Node.js 工具依赖](scripts/build/README.md#nodejs-工具依赖)与[定向回归](tests/README.md#定向回归)说明检查环境。启用本地钩子时运行 `git config --local core.hooksPath .githooks`。修改检查脚本时另运行对应回归。

```sh
node --test tests/checks/test-docs.js
./tests/checks/test-commit-messages.sh
```

交付说明写明修改、实际检查范围、命令、结果及未验证项。平台验证要求遵守上级规范，按实际执行的平台报告结果。

## 实现约束

- **命令与参数分层。** 有子命令的一层只接受预定义子命令和具名选项。自由文本通过具名选项传入，位置参数留给叶子命令。需值选项不得将后续独立选项当作值执行，帮助和版本在执行操作前解析。添加入口时覆盖直接调用、别名及漏值。
- **`src` 代码文件命名。** 生产代码文件名使用单个英文单词，准确概括模块职责；文件过长需要拆分时，采用主文件 `<word>.rs` 与不超过 2～3 个附属文件 `<word>_<subword>.rs`（附属单词不限于名词），禁止 `a_b_c.rs` 三级命名；附属过多或需要三级组织时改为独立子目录。测试文件可用多个单词描述测试场景，不受此限制；`lib.rs`、`main.rs`、`mod.rs` 等通用入口文件例外。
- **标准库与成熟库优先。** 协议解析、HTTP 编解码与连接生命周期、SSH/传输、数据库、TOML 配置等通用能力，优先复用标准库与仓库已验证的成熟库；未经评估不得扩展自制通用实现。
- 新增或替换依赖时，记录精确版本、启用特性、MSRV 与锁文件约束，并依据官方文档核实能力与行为差异。
- 自研例外须有书面证据：外部契约、已评估的替代方案及验证方式、不可用或不兼容的具体原因、维护与安全成本，以及独立审查结论。
- 原型放独立 package 或 `dev-dependencies`，须可独立构建、锁定依赖且不进入生产二进制；迁移、替换或放弃须有明确结论，不让生产双栈长期并存。
- 替换实现必须保持外部契约，包括目录字段与过滤顺序、隐藏上游、原始路径与查询、错误映射、限额和生命周期预算。行为差异须给出最小复现、适配方案与未验证项，经独立评审通过及负责人核验后再切换生产。

## 语言与文档

- 源代码、脚本、配置及文档代码示例中的注释使用英文，包括 Rust 文档注释与 CI 工作流；包描述使用英文。中文用于 Markdown 指南、README 和项目记录。
- 代码、注释与文档描述现状。入库内容不追加变更流水、修订历史或验收流水，变更历史由 Git 承担。
- 文档命名、标题、链接与归档规则见[文档约定](docs/README.md#文档约定)和 [.agents/notes/README.md](.agents/notes/README.md)，不在本文件重复维护。
- 不在代码、文档或任务记录中写入密钥与凭据。

## 提交规范

提交权限、逻辑单元划分、历史整理与集成遵守上级规范；以下是本仓库的消息格式。未经授权不提交或改写历史，不绕过或伪造校验。

- 格式为 `<type>(<scope>): <summary>`，scope 可省略；使用小写仓内模块或 crate 名。type 限 `feat`、`fix`、`docs`、`test`、`refactor`、`chore`、`build`、`ci`、`perf`、`style`、`revert`。
- 整个 subject 为 ASCII 英文且不超过 72 字符；summary 用具体的英文祈使句，无句尾句号。
- 普通提交不带 body。实际 merge 使用 `Merge ...`，大型聚合提交使用 `(merge)` scope；两者须有 body，以 `- ` 列出改动，英文且每行不超过 72 字符，与 subject 间空一行。破坏性变更的 `BREAKING CHANGE:` footer 须符合现有校验器要求。
- subject 与 body 不含外部追踪编号、`#123` 等外部 issue 引用、mention 链接或外部 URL；内部任务编号仅允许 `CAB-<数字>`。已提交正文中以 `#` 开头的行是真实内容，修订时不得丢弃。
- 校验实现见 [.githooks/commit-msg](.githooks/commit-msg)，Git 范围检查见 [scripts/checks/commit-messages.sh](scripts/checks/commit-messages.sh)；本地与 CI 使用同一规则。
