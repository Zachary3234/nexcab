# nexcab 工程文档

设计入口：[nexcab 核心系统设计书](architecture/2026-12-11-nexcab-核心系统设计书.md)。本目录按主题维护正式工程文档；模块说明放在对应 crate 的 `README.md`，仓库根 README 只介绍产品目标与快速开始。

## 目录说明

| 目录 | 内容 |
| --- | --- |
| `architecture/` | 架构设计、实现边界与选型验证 |
| `api/` | 本机管理与 HTTP 网关接口契约 |
| `protocols/` | 跨节点协议与消息样本 |
| `deployment/` | 部署与运行运维 runbook；离线分发、安装、服务控制与诊断见[首次部署与安装指南](deployment/2026-12-24-首次部署与安装指南.md)，离线升级、迁移与恢复见[升级、迁移与恢复指南](deployment/2026-12-24-升级迁移与恢复指南.md) |
| `development/` | 开发计划、验收、[源码构建与自动打包](development/2026-12-30-源码构建与自动打包.md)与[首发操作指南](development/2026-12-28-首发操作指南.md) |

## 规范

- 文件命名为 YYYY-MM-DD-中文主题.md；文件名和各级标题禁止流程编号。确需关联阶段时，在正文写明“阶段编号来自[2026-12-14-NexCab开发计划.md](development/2026-12-14-NexCab开发计划.md)”。
- 文档内不记录修订历史，修订历史由 Git 记录；文档不嵌入提交号或验收流水。
- 引用使用仓内相对链接，文件名大小写一致；可链接标题或源码行号。

依赖和工具链见[选型说明](development/2026-12-19-依赖与工具链选型.md)。版本与发布规则见[版本与发布规则](development/2026-12-24-版本与发布规则.md)；首次部署目标契约见[首次部署版本契约](architecture/2026-12-24-首次部署版本契约.md)。

## 开发工具与测试

在仓库根目录运行下列命令。常用入口由 [package.json](../package.json) 统一定义。

| 用途 | 工具或随包文件 | 对应测试 |
| --- | --- | --- |
| 构建、准备依赖与打包 | [scripts/build](../scripts/build/) | [tests/build](../tests/build/) · `npm run test-build`、`npm run test-prepare`、`npm run test-packaging` |
| 文档、提交说明、版本与工作流检查 | [scripts/checks](../scripts/checks/) | [tests/checks](../tests/checks/) · `npm run test-docs`、`./tests/checks/test-commit-messages.sh`、`npm run test-versions`、`npm run test-workflows` |
| Rust 白名单回归 | [rust-tests.js](../scripts/checks/rust-tests.js) | `node scripts/checks/rust-tests.js` |
| 发布前核对与离线演练 | [scripts/release](../scripts/release/README.md) | [tests/release](../tests/release/) · `npm run test-release` |
| 归档与元数据解析 | [scripts/lib](../scripts/lib/) | [归档回归](../tests/build/test-archive.js) · `npm run test-archives`，在 Windows 上还会验证原生解包 |
| 安装维护与升级恢复 | [Linux](../scripts/build/packaging/linux/) 和 [Windows](../scripts/build/packaging/windows/) 随包文件，原生升级由 `nexcab update` 启动 | [tests/upgrade](../tests/upgrade/README.md) · Linux 上运行 `npm run test-upgrade` |

独立验证项目各自维护入口，见 [Windows 验证](../tests/windows-validation/README.md)、[稳定性测试](../tests/stability/README.md)和 [Hyper 适配验证](../tests/hyper-adapter/README.md)。

## 构建与打包

[源码构建与自动打包](development/2026-12-30-源码构建与自动打包.md)介绍 Linux 与 Windows 原生入口、Docker Compose、离线构建、手工 Cargo、GitHub Actions 和定向回归。Windows 的归档测试用当前调试程序生成 ZIP 并检查原生解包。升级、安装和运维流程见[部署文档](#目录说明)。

## 维护文档

提交前启用[提交前检查](../.githooks/pre-commit)与[提交消息检查](../.githooks/commit-msg)，并运行[引用检查器](../scripts/checks/docs.js)（Node.js 版本与依赖见[选型说明](development/2026-12-19-依赖与工具链选型.md#nodejs-工具依赖)）：

```sh
npm ci --ignore-scripts --no-audit --no-fund
git config --local core.hooksPath .githooks
node scripts/checks/docs.js
```

引用检查器读取 Git 暂存区，未跟踪的文件不能作为依据；命令示例、运行时路径和设计论断仍需人工核实。

版本一致性检查运行 `node scripts/checks/versions.js --mode dev|pr|candidate|tag`（默认 `dev`；CI 以 `--mode dev --check-ci` 接入），模式、参数与基线要求见[版本与发布规则](development/2026-12-24-版本与发布规则.md)；修改版本检查脚本时运行 `node --test tests/checks/test-versions.js`。

准备 russh 必须在 Cargo 构建或测试开始前完成，不可与 Cargo 并行执行。
