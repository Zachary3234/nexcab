# nexcab

NexCab 工作区初始化（CAB-001）的构建入口。工作区使用 Rust 2024 edition、resolver 3，统一版本 0.1.0，不引入第三方 Cargo 依赖。

## 工作区

八个包统一位于 `crates/`：

- `cli`：可执行目标 `nexcab`
- `daemon`：可执行目标 `nexcabd`
- `core`
- `protocol`
- `transport`
- `gateway`
- `client`
- `platform`

包名统一为 `nexcab-<目录名>`。库引用保留 `nexcab_` 前缀。

## 本地验证

前置条件：安装 Rust stable（最低 Rust 1.85，包含 rustfmt 和 clippy），在 Linux 或 Windows 原生终端进入仓库根目录。Windows MSVC 工具链需要 Visual Studio C++ Build Tools。

在干净工作区执行：

```sh
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
```

## 运行可执行目标

两个程序无参数运行时输出程序名、空格和版本号：

```sh
cargo run --bin nexcab
cargo run --bin nexcabd
```

期望输出分别为：

```text
nexcab 0.1.0
nexcabd 0.1.0
```

## CI

`.github/workflows/ci.yml` 在 Linux 与 Windows 上执行格式检查、`--locked` 的 check、Clippy（警告视为错误）、test、build，并断言 `nexcab` 与 `nexcabd` 的无参数版本输出。工作流仅使用 `contents: read` 权限。`Cargo.lock` 由主会话统一生成并提交，CI 通过 `--locked` 保证依赖清单一致。

当前两个入口仅输出版本并退出；常驻和通信逻辑留给后续任务。骨架暂无单元测试，cargo test 验证测试目标及文档测试可编译执行。双平台验收进度见任务看板（本机工作记录，不随仓库发布）。
