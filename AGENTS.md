# nexcab 开发入口

先读任务看板（本机工作记录，不随仓库发布）、[记录索引](.agents/notes/README.md)和指定任务书。所有必要约束应在本项目内可读，缺少协议或需要架构裁决时返回 BLOCKED 并说明所需输入。

按任务范围工作，保留他人改动，不继续派工。实施报告写明修改、测试命令、结果、风险与未验证项。审查结论选 PASS、FIX_REQUIRED 或 BLOCKED，附证据。只读时直接返回结果。主会话负责验收和更新看板。

导航、看板和索引统一命名 README.md，.agents 下其他文档用首次创建日期 YYYY-MM-DD-中文主题.md，仅本机工作记录可在日期后使用任务编号，同名追加 -01。修改和归档保留文件名。废弃材料移入所属 work 或 notes 的 archives，注明日期、原因和替代项，更新链接。不得记录密钥。

交接写明当前分支、未提交变更、阻塞和下一步。决策写明备选方案、理由与影响。知识注明适用范围及验证证据。正式工程说明见 [docs](docs/README.md)。


## 标准库与成熟库优先

- 实现协议解析、HTTP 编解码与连接生命周期、SSH/传输、数据库、TOML 配置等通用能力前，优先使用标准库与已在本仓库验证的成熟库，不得在没有评估的情况下继续扩展自制通用实现。
- 选型记录必须写明库名、精确版本、启用特性、MSRV（与 `rust-version = "1.85"` 对齐）、锁文件约束、依据官方文档核实的能力与已知差异，以及原型是否隔离于生产路径。
- 自研例外必须留存书面记录：需求与外部契约约束、已评估的替代方案及验证方式、不可用或不兼容的具体证据、维护与安全成本、独立审查结论；没有证据不得重写，也不得把未经评审的自研实现当作默认方案。
- 原型与验证测试可以放在独立验证 package 或 `dev-dependencies` 中，但必须可独立构建、锁定依赖且不进入生产二进制；不得让生产双栈长期并存，迁移、替换或放弃都要有明确结论。
- 替换不得改变既有协议或命令的外部契约：目录字段与过滤顺序、隐藏上游、原始路径与查询、错误映射、限额、生命周期预算均须保持。发现库行为差异时给出最小复现、可行适配方案与未验证项，交独立评审与负责人决定；生产切换须等独立评审和负责人核验后再实施。

## Commit messages

- 使用 Conventional Commits：`<type>(<scope>): <summary>`；`type` 限 `feat`、`fix`、`docs`、`test`、`refactor`、`chore`、`build`、`ci`、`perf`、`style`、`revert`；`scope` 可选，使用小写的仓库内模块或 crate 名。
- summary 使用英文祈使句，`type` 小写，纯 ASCII，无句尾句号，不超过 72 字符；禁止纯中文或空泛标题。
- 一个提交只做一个逻辑变更，一句话说清即可，普通提交不得带 body。只有 merge 或其他大型聚合变更才可带 body，且必须在 body 中用 `- ` 逐条列出改动项（实际 merge 提交可用 `Merge ...` subject，聚合提交可用 `(merge)` scope）；subject 与 body 之间使用标准空行，body 每行英文且不超过 72 字符；破坏性变更可使用 `BREAKING CHANGE:` footer。
- 仅当前交付 issue 的实际责任人或顾问小队队长可创建、修订或整理提交。小队持有的 issue 由队长提交。被提及、受托实现、评审、QA 或负责辅助子单均不自动取得主单提交权。提交前从任务管理系统核实身份，无法确认时只交付差异、验证证据和交接说明。
- 一件事一次做完整。先完成实现、测试、相关文档和已知整改，再按独立验收、独立回退的逻辑单元提交。禁止按步骤、文件、检查点或评审轮次拆分补丁串。非提交人用工作树差异或补丁交接，记录基线与差异指纹，不为获取 SHA 创建临时提交。
- 每次提交前检查工作树、暂存差异、近期历史和相关文件历史，在交接中写明合并或新建的理由。同一目标下的补漏、修复、测试和评审整改，即使跨文件也必须合入原提交。原提交为可安全改写的本地 HEAD 时用 `git commit --amend`，标题仍准确时加 `--no-edit`。仅独立目标另建提交。
- 目标非 HEAD 时不得误改最新提交或追加零碎补丁。先核对并发、共享情况与改写授权，必要时保留差异交队长处理。未经授权不得改写他人或共享历史。改写前备份，改写后复验内容、更新 SHA 和评审依据。
- 提交信息必须自包含：subject 与 body 不得包含外部追踪编号、外部 issue 引用（如 `#123`）、mention 链接或任何外部 URL；仓库文档可追溯的内部编号仅允许 `CAB-<数字>`形式。
- 校验器必须区分编辑器注释模板与已提交正文：已存正文中以 `#` 开头的行是真实内容，不得按编辑注释丢弃；校验 Git 范围无效时必须非零失败，合法空范围才可通过。
- 本地通过 `git config core.hooksPath .githooks` 启用校验，CI 使用同一规则；不得绕过或伪造通过。

## Language policy

Use English for all comments in source code, scripts, and configuration files, including Rust doc comments, CI workflows, and code examples in documentation. Use English for package descriptions. Chinese is allowed only in project documentation, including Markdown guides, README files, and project records. Check this rule during implementation and review.

## Local work records

`.agents/work/` contains local task, implementation, and review records. It is ignored by Git and may be absent in a fresh clone. Read its README and assigned task when available. Publish durable contracts and architecture in `docs/`, reusable tests in `tests/`, and scripts in `scripts/`.

仓库文档的文件名和各级标题只描述主题，禁止流程编号。仅在需要关联阶段时于正文注明编号来自[2026-12-14-NexCab开发计划.md](docs/development/2026-12-14-NexCab开发计划.md)。
