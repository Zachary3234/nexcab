# Windows 原生回归工具

从仓库根执行。探针为独立 Cargo workspace，以仓库相对路径引用产品 crates；不再要求现场 src/ 布局。

- `probe/`：CAB-008-WIN 管理管道、真实进程、双向传输探针。
- `win-stop/probe/`：CAB-008-WIN-STOP 正常停止、失败路径及持久化重启探针；保留探针解析回归测试。
- `win-stop/micro/`：四项原生命名管道语义微测。
- `win-stop/scripts/`：参数化原生构建、探针运行与 Linux 回归入口。run-probe 要求全新 WorkDir/ArtifactsDir，拒绝删除预存目录；启动失败、缺失可执行文件或日志写入失败均非零退出，并保留子进程实际退出码。build-native 在 SrcDir 无效、目录切换失败、日志失败或 cargo 步骤失败时非零退出。`test-failure-paths.ps1` 用临时目录与伪探针/伪 cargo 隔离验证上述失败与成功路径。
- `scripts/r04-owned.ps1`、`r05-recover.ps1`：按创建凭据清理/恢复，凭据必须由生产者通过可信渠道保管；不要从遗留目录重建授权。

Linux 编译/解析测试：

```sh
cargo test --manifest-path tests/windows-validation/win-stop/probe/Cargo.toml
cargo check --manifest-path tests/windows-validation/probe/Cargo.toml
cargo check --manifest-path tests/windows-validation/win-stop/micro/Cargo.toml
```

Windows 在原生 MSVC shell 使用同样的 manifest 路径构建。运行 `win-stop/scripts/build-native.ps1` 时显式传 SrcDir、CargoHome、TargetDir、LogDir；运行 `run-probe.ps1` 时传 ProbeExe、BinDir、ChildExe、全新 WorkDir、ArtifactsDir、ResultLog。ChildExe 必须是包含 `app::windows_tests::child_driver` 用例的产品测试可执行文件（由产品 `cargo test --no-run` 生成），不能是 `nexcabd.exe` 或探针自身。停止探针可直接查看 `--help`：在任何写盘前打印用法并退出 0；未知参数、缺值、缺必要路径、`--work`/`--artifacts` 已存在或复用旧 home/barrier 目录都会非零退出且不修改已有数据。输出放在 `output/` 或仓外目录；失败路径自测命令为 `powershell -NoProfile -ExecutionPolicy Bypass -File tests/windows-validation/win-stop/scripts/test-failure-paths.ps1`（仅 Windows PowerShell，伪 cargo 不执行真实构建）；构建探针后可用 `test-probe-entry.ps1 -ProbeExe <探针exe>` 在临时隔离目录核对帮助零写盘与错误拒绝。

历史结果与兼容边界见 迁移报告（本机工作记录，不随仓库发布）。固定现场路径的 R01–R05 执行器仅存于 CAB-008-WIN/CAB-008-WIN-STOP 证据附件，不作为当前复测入口；本迁移不声称重跑 Windows 原生行为。
