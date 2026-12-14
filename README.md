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

在干净工作区执行：

```sh
cargo fmt --all -- --check
cargo check --workspace --locked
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

`.github/workflows/ci.yml` 在 Linux 与 Windows 上执行格式检查、`--locked` 的 check、test、build，并断言 `nexcab` 与 `nexcabd` 的无参数版本输出。工作流仅使用 `contents: read` 权限。`Cargo.lock` 由主会话统一生成并提交，CI 通过 `--locked` 保证依赖清单一致。
