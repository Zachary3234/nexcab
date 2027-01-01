# 升级与恢复测试

在仓库根目录按[定向回归说明](../README.md#定向回归)准备依赖和构建环境。SQLite 测试夹具使用 Node.js 22.14 或更新版本的内置 SQLite。

- 在 Linux 上运行 `npm run test-upgrade`。[测试入口](test-upgrade.js)串行加载停机观察测试和 [scenarios](scenarios/) 下的六组场景。它们使用[共享环境](fixtures/scene.cjs)创建隔离目录和测试数据。
- 在 Windows 上按[构建说明](../../scripts/build/README.md#手工-cargo-与定向回归)准备当前构建的静态 CRT 调试程序，再运行 `npm run test-archives`。[原生解包测试](test-upgrade-windows.js)会使用这两个程序，其他平台跳过其中的 Windows 专项。

## Linux CI 构建配方

[CI](../../.github/workflows/ci.yml)在两个独立的 Ubuntu 运行器上并行执行。主任务串行运行停机观察、迁移与切换、CLI 场景。另一任务串行运行预检与备份、恢复与回滚、隔离恢复、锁与服务及网关场景。CI 用 `node tests/upgrade/test-upgrade.js --group migration` 或 `node tests/upgrade/test-upgrade.js --group recovery` 选择场景组。测试入口检查 [scenarios](scenarios/) 目录中的每个文件是否已分组。常规 `npm run test-upgrade` 运行全部场景。

每个运行器在其临时目录中使用全新的 `CARGO_TARGET_DIR`，并通过 `CARGO_PROFILE_DEV_DEBUG=0` 和 `CARGO_PROFILE_TEST_DEBUG=0` 为普通程序和故障注入驱动关闭调试信息。减小文件体积可降低升级反复校验和复制程序的开销。每个运行器执行一次 `cargo build --workspace --locked`。主任务将这次构建同时用于版本、打包和升级测试。升级步骤通过 `NEXCAB_TEST_PROFILE=debug` 选用调试构建，确认 `debug/nexcab` 和 `debug/nexcabd` 都是可执行文件后再调用测试。已有构建目录或缺失程序都会使任务提前失败。

## 被测入口与夹具

验收断言见[故障场景与恢复](../README.md#故障场景与恢复)。

- 常规端到端用例使用真实安装包、`nexcab update` 和配套的原生守护进程，覆盖预检、一致性备份、暂存、同卷切换、验证与隔离恢复。通过 CLI 写入本机别名，检查同版本升级保留原拼写、完整 ID 和映射，在恢复副本中查询并清除后核对原库与备份。畸形别名数据和同名错误索引须在切换前拒绝。命令行用例验证 `--recover` 续做及 `--restore` 恢复到独立目录。
- 确定性中断用例通过 [native.cjs](fixtures/native.cjs) 启动 Linux 上用 Cargo 生成的 `nexcabd` 单测二进制。该二进制执行相同的 Rust 维护流程，在指定步骤保存前后暂停或结束。发布包只包含普通构建的两个程序。
- [database.cjs](fixtures/database.cjs) 构造 SQLite 业务状态，在实例停机后通过隔离副本查询。[wal.cjs](fixtures/wal.cjs) 构造已提交且尚未回写主库的 WAL，用于核对伴生文件拒绝与证据保全。验证备份和暂存时也通过文件、账本和退出码观察结果。
- [network.cjs](fixtures/network.cjs) 提供测试回环地址上的 HTTP 与套接字进程。Linux 的 `flock --no-fork` 可让测试进程同时持有真实实例锁和网关监听，供归属核对。
- [status-pipe.rs](fixtures/status-pipe.rs) 在 Linux 上即时构建，验证超过单页管道容量的状态报告。

## 模拟后继版本的边界

测试通过 [打包脚本](../../scripts/build/package.js) 的 `--upgrade` 选项生成带 `upgrade` 声明的包。仅替换程序的后继场景使用模拟前版和当前程序，核对格式不变、业务数据保留和同版预检，另验跨格式时不能省略迁移计划。含迁移的声明使用 `migration.driver = "builtin"` 和连续的 SQL 计划，配置改动以 TOML 键和值声明。测试运行维护引擎，在 SQLite 暂存副本上执行整段迁移事务，再验证结构、身份和业务数据。

模拟后继包使用同一套只支持正式 v1 存储格式的守护进程。测试验证事务回滚、切换拒绝、验证失败转人工以及证据保留。真实后继版本启动、新版数据库业务读写和系统服务实机验证须用对应候选单独验收。具体操作边界见[升级、迁移与恢复指南](../../docs/guides/2026-12-24-升级迁移与恢复指南.md)。

夹具和模拟后继包仅供隔离测试。测试检查点、观察器和故障注入不进入普通构建或发行包。夹具只使用测试数据和临时目录。
