# Windows 原生回归工具

从仓库根执行。探针为独立 Cargo workspace，以仓库相对路径引用产品 crates；源码位于工作区内。

- `probe/`：管理管道、真实进程、双向传输探针。
- `win-stop/probe/`：正常停止、失败路径及持久化重启探针；保留探针解析回归测试。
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

## 标准脚本流程（推荐）

为避免每次重新试错，Windows 原生验证优先使用以下仓库脚本；所有路径按调用者当前文件系统位置解析，日志与运行目录应放在仓库外或独立临时目录。

- `scripts/windows-native-gates.ps1`：标准原生门禁驱动。接收 `-SrcDir`、`-CargoHome`、`-TargetDir`、`-LogDir`；可选 `-ExpectedRustcRelease`（如 `1.100.0`）、`-LockSha256`、`-Offline`、`-SkipFetch`、`-RunTests`、`-UsePrebuiltNasm`。脚本通过 `.NET Process` 异步捕获 stdout/stderr（避免旧版 PowerShell 重定向写空日志），记录每步退出码/日志字节数、`toolchain`/`step` 摘要、二进制 SHA-256，并递归定位包含 `app::windows_tests::child_driver: test` 的唯一产品测试可执行文件写入 `child-exe.txt` 与 `gates-summary.log`。示例（虚构路径）：
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\windows-validation\scripts\windows-native-gates.ps1 `
    -SrcDir C:\work\nexcab-src -CargoHome C:\work\cargo-home -TargetDir C:\work\target -LogDir C:\work\gates-logs `
    -ExpectedRustcRelease 1.100.0 -SkipFetch
  ```
- `scripts/console-daemon.ps1` + `scripts/ConsoleDaemonDriver.cs`：控制台感知的守护进程标准起停脚本（Windows 优雅停止需要控制台与定向 `CTRL_BREAK_EVENT`）。
  - `-Action Run -DaemonExe <nexcabd.exe> -HomeDir <home> -WorkDir <run-dir>`：阻塞等待守护进程；在长连接 SSH/CI 后台会话中运行。分配控制台、以新进程组启动、写 `daemon.pid`/`daemon.exit`、stdout/stderr 日志。
  - `-Action Status -CliExe <nexcab.exe> -WorkDir <run-dir> [-InstanceName <name>]`：以同一实例环境执行管理 `status` 握手。
  - `-Action Stop -WorkDir <run-dir> [-StopTimeoutSeconds 10]`：按 `daemon.pid` 附加目标控制台并发送 `CTRL_BREAK_EVENT`，等待退出并报告退出码。
  - `-InstanceName` 会设置进程级 `USERNAME`，用于同用户多实例的管理命名管道隔离；`-EnvPairs KEY=VALUE` 可传递测试进程环境（如信任材料路径）。就绪判定仍应同时核对本次 PID 的监听日志与 `status` RPC 成功。
- `win-stop/scripts/build-native.ps1` 已改用 `cmd.exe` 文件重定向 + 退出码等待，不再使用旧版 PowerShell 的 `*>` 原生命令重定向；其回归仍由 `test-failure-paths.ps1` 覆盖。

## Windows 服务就绪归属回归

在原生 Windows 上，以当前账户运行。传入同一构建产出的 `nexcab.exe` 和 `nexcabd.exe` 所在目录，以及父目录已存在的全新工作目录。使用系统 .NET Framework C# 5 编译器直接编译仓库中的 `scripts/build/packaging/windows/NexCabService.cs`，由夹具调用实际 `OnStart` 和 `OnStop`。夹具无需注册服务或变更账户。每个场景使用独立的运行目录和随机命名管理管道。夹具从系统选取两个不同的非零回环端口，分别写入节点和网关监听配置。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\windows-validation\scripts\test-service-readiness.ps1 `
  -BinDir C:\work\target\release -WorkDir 'C:\work\evidence\service readiness'
```

- 真实 daemon/CLI 验证启动、普通 `status`、PID 归属、定向停止和重启。
- 同一隔离管道已有 daemon 时，先确认普通 `status` 可读。新子进程保持存活但不绑定该管道，包装器必须拒绝启动、回收本次子进程并保留旧 daemon 的查询能力。独立的错误 PID 用例确认私有探针连到管道后直接关闭，服务端未收到管理请求。
- 受控子进程提供同 PID 的错误响应和无响应端点，并验证提前退出、探针返回成功时子进程已退出，以及探针死等超时的拒绝和回收。
- 成功时 `readiness.log` 最后一行是 `PASS service readiness`。失败返回非零并保留日志、输入及夹具 SHA-256 和故障触发标记。Windows Job Object 统计每个场景的进程回收，并在夹具退出或被超时终止时兜底回收其进程树。
