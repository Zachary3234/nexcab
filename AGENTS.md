# nexcab 开发入口

先读任务看板（本机工作记录，不随仓库发布）、[记录索引](.agents/notes/README.md)和指定任务书。所有必要约束应在本项目内可读，缺少协议或需要架构裁决时返回 BLOCKED 并说明所需输入。

按任务范围工作，保留他人改动，不继续派工。实施报告写明修改、测试命令、结果、风险与未验证项。审查结论选 PASS、FIX_REQUIRED 或 BLOCKED，附证据。只读时直接返回结果。主会话负责验收和更新看板。

导航、看板和索引统一命名 README.md，.agents 下其他文档用首次创建日期 YYYY-MM-DD-中文主题.md，仅本机工作记录可在日期后使用任务编号，同名追加 -01。修改和归档保留文件名。废弃材料移入所属 work 或 notes 的 archives，注明日期、原因和替代项，更新链接。不得记录密钥。

交接写明当前分支、未提交变更、阻塞和下一步。决策写明备选方案、理由与影响。知识注明适用范围及验证证据。正式工程说明见 [docs](docs/README.md)。

## Commit messages

- 使用 Conventional Commits：`<type>(<scope>): <summary>`；`type` 限 `feat`、`fix`、`docs`、`test`、`refactor`、`chore`、`build`、`ci`、`perf`、`style`、`revert`；`scope` 可选，使用小写的仓库内模块或 crate 名。
- summary 使用英文祈使句，`type` 小写，纯 ASCII，无句尾句号，不超过 72 字符；禁止纯中文或空泛标题。
- 一个提交只做一个逻辑变更，一句话说清即可，普通提交不得带 body。只有 merge 或其他大型聚合变更才可带 body，且必须在 body 中用 `- ` 逐条列出改动项（实际 merge 提交可用 `Merge ...` subject，聚合提交可用 `(merge)` scope）；subject 与 body 之间使用标准空行，body 每行英文且不超过 72 字符；破坏性变更可使用 `BREAKING CHANGE:` footer。
- 提交信息必须自包含：subject 与 body 不得包含外部追踪编号、外部 issue 引用（如 `#123`）、mention 链接或任何外部 URL；仓库文档可追溯的内部编号仅允许 `CAB-<数字>`形式。
- 校验器必须区分编辑器注释模板与已提交正文：已存正文中以 `#` 开头的行是真实内容，不得按编辑注释丢弃；校验 Git 范围无效时必须非零失败，合法空范围才可通过。
- 本地通过 `git config core.hooksPath .githooks` 启用校验，CI 使用同一规则；不得绕过或伪造通过。

## Language policy

Use English for all comments in source code, scripts, and configuration files, including Rust doc comments, CI workflows, and code examples in documentation. Use English for package descriptions. Chinese is allowed only in project documentation, including Markdown guides, README files, and project records. Check this rule during implementation and review.

## Local work records

`.agents/work/` contains local task, implementation, and review records. It is ignored by Git and may be absent in a fresh clone. Read its README and assigned task when available. Publish durable contracts and architecture in `docs/`, reusable tests in `tests/`, and scripts in `scripts/`.

仓库文档的文件名和各级标题只描述主题，禁止流程编号。仅在需要关联阶段时于正文注明编号来自[2026-12-14-NexCab开发计划.md](docs/development/2026-12-14-NexCab开发计划.md)。
