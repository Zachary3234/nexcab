# 升级故障矩阵测试夹具（仅测试）

本目录是 **测试专属夹具**，不属于任何生产包、生产二进制或受支持版本路径。
所属阶段编号来自
[2026-12-14-NexCab开发计划.md](../../docs/development/2026-12-14-NexCab开发计划.md)。
它只被 `scripts/test-upgrade.js`（`npm run test-upgrade`）使用：测试用
`scripts/package.js`（带 `--upgrade <descriptor>` 选项）构建一个带 `upgrade`
清单段的测试包 B，并把本目录的 `migrate.py` 作为迁移驱动暂存进 B。默认
`package.js` 构建（不带 `--upgrade`）不包含本目录任何内容，因此夹具不会进入
生产分发包。

## 内容

- `migrate.py`：测试专用迁移驱动。接受 `migrate --db <path> --plan <plan.json>`，
  在单个事务内对暂存数据库副本应用迁移计划，把 `user_version` 置为计划最高版本；
  任何错误整体回滚并非零退出（升级工具保留暂存副本并阻断切换）。仅测试环境
  变量可记录调用次数（`NEXCAB_TEST_MIGRATE_LOG`）、追加事务内 SQL
  （`NEXCAB_TEST_MIGRATE_EXTRA_SQL`）或在提交后写标记并短暂延迟
  （`NEXCAB_TEST_MIGRATE_MARKER`/`NEXCAB_TEST_MIGRATE_AFTER_COMMIT_MS`），用于
  崩溃恢复与故障矩阵编排；默认不设置时行为不变。

## 与真实迁移引擎的关系（已知差距）

生产迁移引擎位于 `crates/daemon/src/storage/migration.rs`（`migrate()`，要求从
版本 1 起的连续版本、FullV1 契约）。本夹具**不调用**该 Rust 引擎：在 CI 中构建一个
链接守护进程树的 Rust 夹具二进制不现实（目标目录无可复用的产物布局），且计划中的
后继版本 B 本身就是测试模拟。被测的**真实逻辑是升级工具本身**——预检、一致性备份、
暂存、离线迁移编排、原子切换、验证与失败停服确认（`scripts/upgrade.js` 与
`scripts/upgrade_ops.js`）。迁移的 SQL 由描述符提供（测试专属），驱动按事务执行。

因此：迁移的"引擎事务保证"由守护进程存储测试覆盖；夹具路径覆盖的是升级工具对
迁移步骤的编排、失败处理与证据保留。详见 `docs/deployment/` 下的升级迁移与恢复指南。

## 禁止事项

- 不得将本目录或由其构建的测试包 B 用作发布包（见后续实机验收安排）。
- 不得把夹具引入生产二进制、生产版本或可重新开启的版本检查绕过开关。
- 夹具只记录测试数据，不得写入密钥、凭据或真实用户路径。