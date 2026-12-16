# Hyper 适配验证原型

独立 Cargo workspace（`[workspace]` 空表使其不进入根 workspace），通过仓库相对路径依赖产品 `nexcab-transport`，只使用其公开 `TransportSession`/`TransportStream` 在真实 russh SSH session channel 上验证 Hyper 1.x + Tokio 适配能力。原型不进入 `nexcabd`、`nexcab-gateway` 或生产依赖，不与现有自制网关协议栈并存。

```sh
cargo fmt --manifest-path tests/hyper-adapter/Cargo.toml --all -- --check
cargo test --manifest-path tests/hyper-adapter/Cargo.toml --locked --release -- --nocapture --test-threads=1
cargo clippy --manifest-path tests/hyper-adapter/Cargo.toml --locked --all-targets -- -D warnings
```

端口默认在 `127.0.0.1` 的 `39200-39299` 范围内自动选择空闲端口；可用 `NEXCAB_PROTOTYPE_PORT_BASE` 调整起点、`NEXCAB_PROTOTYPE_BIND_HOST`/`NEXCAB_PROTOTYPE_CONNECT_HOST` 指定跨机地址。`NEXCAB_PROTOTYPE_BP_MIB` 调整背压用例数据量（默认 32）。测试结束自动关闭监听、会话与流；原始日志由调用方重定向保存到工作区根 `tmp/` 的本次任务目录。

覆盖场景（已有核心能力为 TCP 与真实 SSH channel 各一套）：流式大包全双工转发、`Expect: 100-continue` 时机（含上游连接失败不发 100）、上游提前响应、双向背压（初始写入、连续两次稳定采样、下载逐字节/上传校验和）、中途取消与清理、关闭/停止预算（每场景同一 T0 共用 200 ms 截止与可信关闭判定）、解析预读字节保留。另有协议边界探针：精确 128/129 头与 32768/32769 总长边界、单行 9 KiB 头、重复相同 `Content-Length` 与 `Content-Length`+`Transfer-Encoding`、trailer 限额、`Date`/头超时/24 KiB 多头、上游 100/103/101 与分帧错误、服务端 101/103、chunked+trailer 流水线与无效 chunk 关闭。`cargo test --lib` 运行关闭判定与停滞检测的分类反例。前置适配检查覆盖 `tests/precondition_probe.rs`：基于 `httparse` 1.10.1 的有界前置/后置校验原型（不另造完整编解码器）覆盖原始请求目标、单行/总头/头数限额、重复 CL、CL+TE、裸 LF、版本 505、HTTP/1.0+chunked 候选策略、keep-alive/预读回放、同次写入流水线下无效第二请求顺序（含空体/HEAD/204/304/流式/错误/取消/停止、短声明响应与客户端写/flush 故障）、上游 101/1xx、响应头分帧 502、请求与响应 chunk/trailer 限额、写头门控 100 Continue、提前响应 Connection 头控制、停止共享截止下的背压写入/排空/flush/shutdown/任务回收、部分请求头停止观察、有效/保留容量/瞬态副本/同刻并发峰值与名义预算标注；响应线上观察器复用 httparse 1.10.1 解析响应头/chunk-size/trailer，并补充块长数字前缀严格校验；`cargo test --lib` 覆盖缺失数字/仅空白/仅扩展/坏 CRLF 及逐字节切分均不计完成、不释放 400，合法零块/flush 计数释放。依赖版本、差异与生产迁移前置台账见 [成熟库复用与 Hyper 适配验证](../../docs/architecture/2026-12-15-成熟库复用与Hyper适配验证.md)，检查点证据与方案见 [Hyper 生产前置适配方案与隔离验证](../../docs/architecture/2026-12-16-Hyper生产前置适配方案与隔离验证.md)。
