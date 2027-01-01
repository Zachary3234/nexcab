---
name: nexcab-release
description: 判断 NexCab 变更影响、编写双语发布说明，核对源码与本地验收、仓库保护、标签放行、原包和撤回条件。
---

# 版本与发布核对

先确定任务止于影响分析、本地准备还是获权发布。日常开发出包用 [nexcab-build](../nexcab-build/SKILL.md)。源码公开、正式发布与撤回分别依用户授权。技能、运行记录和本地检查结果只提供证据。

## 判断版本影响

按[版本策略](../../../docs/protocols/2026-12-24-版本策略.md)核对产品、协议、可选能力和持久格式。普通开发沿用工作区产品号。触及受保护契约或样本时说明影响、兼容性和验证，有工具变化时外部核对精确字节差异。按[版本检查](../../../scripts/release/README.md#版本检查)生成仓外冻结清单，保留原始字节。首发以获准的干净 `0.1.0` 源码为基线。

## 编写发布说明

准备每个版本时更新 [GitHub Release 正文](../../../.github/RELEASE.md)，在冻结源码前随本版版本变更提交。正式的 `release`、`tag` 预检要求正文为可解码的 UTF-8 普通文件，且至少含一个非空白字符。先写中文，再写英文。每种语言按下表顺序使用 Markdown 二级标题，只写有内容的章节。

| 中文 | 英文 |
| --- | --- |
| 新增功能 | New Features |
| 体验优化 | Improvements |
| 问题修复 | Bug Fixes |
| 其他变更 | Other Changes |
| 注意事项 | Important Notes |

一般变更可列在「其他变更」。升级前需要执行的操作、兼容性提醒和迁移要求放在「注意事项」。

中英文的章节和条目逐项对应。用简短的项目符号条目列出经核实的本版变更。涉及不兼容变更时，写明受影响的用法和迁移方式。按 Git 记录核对实际贡献者，中英文对应条目标注相同的贡献者。中文以 `。@用户名` 结尾，英文以 `. by @用户名` 结尾。

首版在中英文「新增功能」下集中列出首版提供的命令，清单使用「首版命令行工具：」和「Initial release CLI commands:」。后续版本有命令新增、调整或删除时，在中英文对应章节用「命令行工具变更：」和「CLI changes:」集中列出本版变化。没有命令变化时省略清单。

清单每行先写完整命令字符串，再写说明。删除的命令单独列一行，给命令加删除线，格式为「~~`旧命令`~~ — 原功能、已移除及替代命令」。没有替代时写明无替代。替代命令另起一行，写清新用法。保留名称但行为变化的命令也单独列一行，说明旧行为和新行为。清单统一在标题的冒号后署名。

以下首版示例仅有新增功能。

```markdown
## 新增功能

- 支持查看守护进程状态。@Zachary3234
- 首版命令行工具：@Zachary3234
  - `nexcab status` — 查看守护进程状态

## New Features

- Added daemon status reporting. by @Zachary3234
- Initial release CLI commands: by @Zachary3234
  - `nexcab status` — Show daemon status
```

以下示例展示后续版移除旧命令、引入替代命令及调整现有命令的写法。

```markdown
## 体验优化

- 命令行工具变更：@Zachary3234
  - ~~`nexcab service tcp <NODE:ENTRY> <PORT|auto>`~~ — 原用于固定远端 TCP 服务的本机映射端口或恢复自动分配。本版已移除，由 `nexcab service set` 取代
  - `nexcab service set <NODE:ENTRY> --port <PORT|auto>` — 用具名选项 `--port` 固定本机映射端口，用 `--port auto` 恢复自动分配
  - `nexcab service list` — 原先列出本机服务组与远端 TCP 映射，现在按节点和组分层显示本机与远端的 HTTP 和 TCP 服务

## Improvements

- CLI changes: by @Zachary3234
  - ~~`nexcab service tcp <NODE:ENTRY> <PORT|auto>`~~ — Previously pinned a local port for a remote TCP service or restored automatic allocation. Removed in this release and replaced by `nexcab service set`
  - `nexcab service set <NODE:ENTRY> --port <PORT|auto>` — Pin a local mapping port with `--port` or restore automatic allocation with `--port auto`
  - `nexcab service list` — Previously listed local service groups and remote TCP mappings. Now groups local and remote HTTP and TCP services by node and group
```

## 首发准备与放行

按[发布核对](../../../scripts/release/README.md#正式发布核对)用本地 Docker 验收源码和打包配方，核对全新安装、恢复适用性和[第三方声明](../../../scripts/release/README.md#第三方声明)。按行为风险独立复核交付。RC 可选，仅用于隔离验证。正式版本和包由标签运行核对。

确认源码公开已获权、受保护的 `main` 指向冻结提交、该提交最新主线推送 CI 成功、仓库和标签规则已实际核对、版本和标签均未占用后，由获权负责人[推送轻量正式标签](../../../scripts/release/README.md#远端操作)。工作流完成双平台原生构建和验包，草稿正文保留原有运行身份标记。发布控制器以同一次 PATCH 填入冻结提交的 `.github/RELEASE.md` 并公开 Release，再匿名比对正文和六件。核对同一次完整运行的提交、树、两平台原包及匿名回读结果。

## 中断与撤回

中断后先只读核对标签、指定草稿或公开 Release、正文和原件。仍为草稿时核对正文的原有运行身份标记，已公开时核对正文与冻结文件一致。仅在[续作条件](../../../scripts/release/README.md#中断处理)满足时由原负责人完整重跑。发现坏包先阻止分发、保全原件和证据，按[分发和撤回](../../../scripts/release/README.md#分发和撤回)处理。交付写明已核实状态、未满足条件和未验证范围。
