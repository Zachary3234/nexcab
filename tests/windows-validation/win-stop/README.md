# CAB-008-WIN-STOP Windows 优雅停止原生验证

本目录保存 CAB-008-WIN-STOP（CAB-008-WIN-STOP）的原生 Windows 微测、探针源码、可复现脚本与结果。实现与记录提交见任务书、实施报告与两级看板。

## 目录

- `micro/`：先于产品改动执行的原生命中管道语义微测（`nexcab-win-stop-micro`），验证 40 KiB 响应写完仅关闭服务端句柄后客户端完整读回、滞读写 `CancelIoEx` 取消释放、半帧挂起读取消、同名立即重绑。
- `probe/`：原生 Windows 验证探针（`nexcab-win-stop-probe`），使用 `CreateProcessW + CREATE_NEW_PROCESS_GROUP` 共享控制台，`GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 子进程 PID)` 定向停止，独立控制台 `CTRL_C_EVENT` 驱动，记录 API 返回、单调计时、等待进程、`GetExitCodeProcess` 与逐项日志；包含 cfg(test) 子进程驱动的启动屏障/故障注入/预算注入。
- `scripts/`：`build-native.ps1`（Windows 原生构建/测试步骤与产物哈希）、`run-probe.ps1`（执行探针并保存结果日志）、`linux-regression.sh`（Linux 五项与 daemon 真实进程回归）。
- `results/`：最终提交 `6b23297` 的原生证据日志（Linux 轮次、Windows 探针输出、构建步骤日志、哈希清单）。

## 先决条件与目录

- 本轮在 Linux 仓库根目录归档指定实现版本的工作区清单、锁文件、源码、协议样本和当时使用的 Windows 停止验证工具。原始命令和归档路径随验证记录单独保存。
- Windows 隔离目录示例：`C:\work\win-stop-final\{repo,registry,target,run,artifacts}`；`CARGO_HOME` 使用隔离复制的离线 registry，`CARGO_NET_OFFLINE=true`，`CARGO_TARGET_DIR` 指向该目录全新 `target`。
- 使用隔离的 Windows x64 验证环境和 MSVC 工具链。探针和微测运行原生 `nexcabd.exe` 和测试驱动。结束后仅清理本轮创建的 home 目录，单独保存日志和探针产物。

## 复现步骤

1. 上传 `git archive` 包到 `C:\work\win-stop-final-src.tar.gz`，解压到 `win-stop-final\repo`，将只读离线 registry 复制到 `win-stop-final\registry` 并复制 `.package-cache*`。
2. Windows PowerShell 执行 `scripts/build-native.ps1 -SrcDir <repo> -CargoHome <base> -TargetDir <base>\target -LogDir <logdir>`；记录 `fmt`/`check`/`clippy`/`build`/`build-bin`/`test-build`/`test` 退出码与 `nexcab.exe`/`nexcabd.exe` 哈希。
3. 从 `target\debug\build\nexcab-daemon\*\out\nexcab_daemon-*.exe` 取最新测试驱动路径；在 `CARGO_TARGET_DIR=<base>\probe-target` 离线构建 `win-stop/probe`。
4. 执行 `scripts/run-probe.ps1 -ProbeExe <probe-target>\debug\nexcab-win-stop-probe.exe -BinDir <base>\target\debug -ChildExe <driver.exe> -WorkDir <base>\run -ArtifactsDir <base>\artifacts -ResultLog <logdir>\probe-final.log`。
5. Linux 仓库根执行 `scripts/linux-regression.sh <repo-root> <log-dir>`。

## 结果摘要（最终提交 `6b2329791dc676476ffe60716a89518510f5c4d8`）

- Windows 原生命令 `fmt`/`check`/`clippy -D warnings`/`build`/`build --locked -p nexcab-daemon --bin nexcabd`/`test --no-run`/`test --workspace --locked --no-fail-fast` 全部退出 0；原生探针 23/23 PASS。
- 微测 4/4 PASS（完整读回、滞读写取消、半帧读取消、同名重绑）。
- Linux `fmt`/`check`/`clippy`/`build`/`test` 退出 0，`cargo test --workspace --locked` 316/316，`gateway_daemon_e2e`+`admin_daemon_e2e` 25/25。
- 明确兼容性变化：Windows 无控制台启动输出诊断并以退出码 1 退出；需附加控制台启动（详见 `crates/daemon/README.md` 与根 README 的「Windows 优雅停止与使用兼容性变化」）。
- 清理：probe 移除全部测试 home 目录（`remaining_homes=0`），最终管理管道不可连接（`admin_endpoint_absent=true`），各例验毕端口可重绑/不可连接、无残留本轮进程；保留日志与探针产物，未修改防火墙或系统服务。
- 未验证项：真实内核 `WaitForSingleObject`/`CancelIoEx` 永久挂起、真实 OS 等待错误（以平台标记单测 + cfg(test) `admin_wait_error` 进程级故障注入替代）、关闭窗口/注销/关机事件、跨机直连与防火墙规则（本轮仅本机回环与命名管道）、独立普通账户非属主 ACL 复测（沿用既有 DACL 描述符与 CAB-008-WIN 证据）。


## R01 修订与原生重测（实现 c976fc883bc0793e37778637339a5d83c4499fa4）

按评审人 R01（`2062312`，FIX_REQUIRED）修订并重测，结果见 R01 整改报告及配套验证记录：

- 产品修复 pending I/O 寿命安全：`PendingOperation` 守卫覆盖可取消流与旧同步服务路径，谓词 panic/等待失败/取消路径先取消并 `GetOverlappedResult` 确认完成再释放事件、`OVERLAPPED` 与缓冲；平台原生单测 17/17（含谓词展开、等待失败、旧路径等待失败、真实完成抢先顺序）。
- 探针精确解析时序字段（`released_at_t0` 不再误命中 `admin_released_at_t0`），3 项解析回归通过；旧数据按原始 stderr 重算并保存到独立的时序复算表，原报告保留。
- 探针新增/修订合法未确认写（完整新态/一致旧态）、可观察读/写 pending（第二连接阻塞 + `PeekNamedPipe` 部分响应）、写完未读可观察、有效请求处理中停止、cfg(test) 网关线程 ready 发送前屏障（主线程真实处于 `wait_ready`）、逐例同 home/同端口/同身份重启；最终探针 28/28 PASS，`cargo test --workspace` 250 passed/0 failed，Linux 316/316 + 25/25。
- 产物/脚本哈希与清理见当轮证据清单；R01、旧证据、旧报告与失败轮次保留。


## R02 阶段证据补证（实现 1796cac09be2a0fcf50e1cb16003819390307026）

按评审人 R02（`c27b7b3`，仅第 3 项剩余）补证，结果见 R02 阶段证据补证报告及配套验证记录：

- 在真实服务端路径增加仅 cfg(test) 测试驱动接线的 `PendingObserver`：`ReadFile`/`WriteFile`/`ConnectNamedPipe` 返回 `ERROR_IO_PENDING` 后对同一 pending 操作按唯一 id 记录 `Issued`、`GetOverlappedResult` 确认后 `Confirmed`、事件/OVERLAPPED 释放后 `Released`；正式 exe 不传 observer。
- 新增三个直接阶段用例：`pending_half_header_read_stage`（requested=2）、`pending_half_body_read_stage`（requested=42）、`pending_response_write_stage`（requested=12581），均先见 pending 标记/停止前无 confirmed/released，再 BREAK，同 id 顺序 `pending → confirmed(final_code=995) → released`，退出 0 并同 home/端口/身份重启。
- 保留原 28 个正式 exe/故障注入用例；探针最终 31/31 PASS，Windows 250/0、探针单测 3/3、Linux 316/316+25/25；修正合法未确认写新态与 initialize 身份表述。旧证据、日志与失败轮次保留。


## R03 观察器异常边界整改（实现 7b112ac6f5ed51a97b1f2fbc4ca599ad5ca35711）

按评审人 R03（`beb83db`，寿命安全局部重开）修订并重测，结果见 R03 整改报告及配套验证记录：

- `PendingOperation` 先构造持有 pending 操作的守卫再通知 `Issued`；`Issued`/`Confirmed`/`Released` 回调均由 `catch_unwind` 隔离，观察失败置 `observer_failed` 抑制后续事件并累加 `pending_observer_failures()`；Drop 在已有展开期间不再向外抛错。
- 新增平台原生测试（真实 pending 管道读）：三阶段回调逐个 panic 隔离、谓词展开叠加回调 panic 的取消→完成确认→资源释放顺序与同名重绑；平台 19/19、Windows 工作区 252/0、探针 31/31、探针单测 3/3、Linux 316/316+25/25；三个直接阶段事件仍为 `id=5 pending→confirmed(995)→released`。
- 产物/脚本哈希与清理见当轮证据清单；旧证据、报告、评审与失败轮次保留。


## R05 单测完成同步修复（实现 ad6e9f3d6a57c264e73442518ae49859a691a48a）

按项目负责人 R05（`255d76e`，Windows 并行全工作区单测竞态）仅定向修订 `crates/gateway/src/server.rs` 测试，结果见 R05 修复报告及配套验证记录：

- 删除外层 140ms sleep 推断，改用 `supervised.tasks.join_next().await` 显式等待任务自然完成并离开 `JoinSet`，断言 `active_tasks=0`、`t0.elapsed()>120ms` 后再调用 `finish(false)`；保留原 125ms 任务休眠与全部断言，不改生产代码/预算，不加长 sleep、不用重试。
- Windows 并行全工作区 252/0（目标测试 ok）、探针 31/31、探针单测 3/3；Linux 316/316+25/25。旧失败日志单独保留；新成功日志与产物哈希见 `MANIFEST.md`。
