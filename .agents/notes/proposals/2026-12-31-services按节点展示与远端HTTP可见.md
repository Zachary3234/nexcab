# services 按节点展示与远端 HTTP 可见

本提案讨论改进 `nexcab services` 的展示内容：按节点分组显示本机和远端服务，本机排第一，远端节点随后；每个节点下按服务组排列。远端节点不仅显示 `tcp_port` 映射，也显示共享的 `http_path` 服务入口。当前处于待决定阶段，尚未实施。

## 现状与问题

当前 `nexcab services` 输出把本机服务组和远端 TCP 映射混在一起：

- 本机服务组以 `group:` / `entry:` 显示，带有 `upstream`、`visibility`、`auth` 等配置字段。
- 远端只列出 `tcp_port` 映射，格式为 `mapping: source_node_id=<完整 64 位 ID> entry_id=... assigned_port=...`。
- 远端共享的 `http_path` 服务不会出现在 `services` 结果里。它实际上已经在节点目录协议中携带 `endpoint_type` 和 `endpoint`，但本机管理查询和 CLI 展示没有把它暴露出来。
- 远端映射显示完整 `node_id`，长且不易读；本机/远端和组归属也不直观。
- 用户无法一眼看出某个远端节点共享了哪些 HTTP 入口、TCP 服务以及当前是否可访问。

## 建议的展示格式

提议的默认输出示例（假设 Linux 远端节点保留了共享的 `demo` 组；实际若 `demo` 为 `local`，该组不会出现在远端）：

```text
snapshot_version: 0

local:
  group: win-demo (Windows Demo) visibility=shared enabled=true
    entry: http://127.0.0.1:5080/api/win/ id=web (NexCab Windows Demo HTTP) endpoint_type=http_path
  group: demo (Demo) visibility=local enabled=true
    entry: 127.0.0.1:19182 id=echo (NexCab Demo TCP Echo) endpoint_type=tcp_port mode=direct

remote: node-9fcb90ff alias=fe9 state=online
  group: demo (Demo)
    entry: 127.0.0.1:50000 id=echo (NexCab Demo TCP Echo) endpoint_type=tcp_port mode=auto state=active
    entry: http://127.0.0.1:5080/node:fe9/api/demo/ id=web (NexCab Demo HTTP) endpoint_type=http_path
  group: http-tcp (Demo HTTP over TCP)
    entry: 127.0.0.1:50001 id=http (NexCab Demo HTTP via TCP) endpoint_type=tcp_port mode=auto state=active

remote: node-abcdef12 alias=- (abcdef12) state=offline offline_reason=dial_failed (cached)
  group: demo (Demo)
    entry: http://127.0.0.1:5080/node:node-abcdef12/api/demo/ id=web (NexCab Demo HTTP) endpoint_type=http_path (unavailable)
```

### 节点行

- 本机节点固定为：
  ```text
  local:
  ```
  不显示本机名称和 `node_id`。
- 远端节点格式：
  ```text
  remote: <显示名称> alias=<别名|-> state=<状态> offline_reason=<原因|->
  ```
- 不在常规输出中显示完整 64 位 `node_id`。只有两个远端节点显示名相同且没有可区分别名时，才在节点行附加短 ID 后缀，例如：
  ```text
  remote: node-9fcb90ff alias=- (9fcb90ff) state=online
  ```
- 本机节点排第一；远端节点按确定性规则排序（建议在线优先，再按别名/显示名/短 ID/节点 ID 排序）。
- 离线远端节点保留上次同步的缓存服务时，在节点行标 `(cached)`，并在每个不可访问条目地址后标 `(unavailable)`；不显示状态时保持默认字段格式。
- `offline_reason=-` 可按现有 `nodes` 风格保留；或在状态为 online 时省略，具体在实现前统一固定。

### 组和条目行

- 每个节点下按组显示，组按 `group_id` 排序，条目按 `entry_id` 排序。
- 组头沿用可读形式：
  ```text
  group: <group_id> (<name>)
  ```
  本机组可继续显示 `visibility=... enabled=...`；远端目录只包含共享条目，组头不强行显示本机配置字段。
- 条目统一以**访问地址**开头，再显示 `id`、名称和类型：
  ```text
  entry: <访问地址> id=<entry_id> (<显示名称>) endpoint_type=<http_path|tcp_port> ...
  ```
- `http_path` 访问地址：
  - 本机：`http://127.0.0.1:5080/api<endpoint>`
  - 远端：`http://127.0.0.1:5080/node:<节点引用>/api<endpoint>`
  - 节点引用使用别名优先；无别名时使用显示名；节点引用和路径需按 URI 规则正确编码，确保输出可直接复制。
- `tcp_port` 访问地址：
  - 本机服务直接使用上游端口：`127.0.0.1:<本机端口>`，标 `mode=direct`
  - 远端服务使用本机分配映射端口：`127.0.0.1:<assigned_port>`，显示 `mode=auto|manual` 和 `state=active|unallocated|conflict`
- 远端 `tcp_port` 只在存在错误时显示 `last_error=...`；默认列表不显示 `upstream`（目录协议不共享上游地址）。
- 本机默认列表精简，隐藏 `upstream`、`visibility`、`auth` 等配置细节；完整本机组配置仍通过现有 `nexcab services <GROUP>` / `nexcab service list <GROUP>` 查看。
- 远端目录健康状态只显示有明确结论的 `status=healthy` 或 `status=unhealthy`；`unknown` 省略。若健康状态不可用或不适合默认列表，可保持省略。

## 查询语义

`nexcab services` 与 `nexcab service list` 等价；`nexcab service` 下的目标查询按以下层级工作：

| 命令 | 查询层级 | 行为 |
| --- | --- | --- |
| `nexcab services` | 全部 | 本机 `local:` 总览在前，随后所有远端节点总览。 |
| `nexcab service <GROUP>` | 本机组 | 保持现有完整组详情字段；不带冒号时优先按本机组解析。 |
| `nexcab service <NODE>` | 远端节点级 | 显示该远端节点的节点行及其全部分组、条目；本地不存在同名组时把目标按节点引用解析。 |
| `nexcab service <NODE>:<GROUP>` | 远端组级 | 显示该远端节点下指定组的组头和全部条目，不展开其他组。 |
| `nexcab service <NODE>:<ENTRY>` | 远端条目级 | 显示该条目所属节点、组和条目本身；`http_path` 和 `tcp_port` 都支持，`tcp_port` 同时显示本机映射端口和映射状态。 |

### `NODE:GROUP` 与 `NODE:ENTRY` 的解析规则

远端节点内条目 ID 全局唯一，组 ID 独立命名空间，两者可能同名。为避免改变既有 `NODE:ENTRY` 用法，建议按以下顺序解析冒号后的目标：

1. 先按远端节点内的 `entry_id` 精确匹配；命中则按条目级展示。
2. 没有匹配条目，再按远端节点内的 `group_id` 精确匹配；命中则按组级展示。
3. 两者都不命中返回 `service not found`（退出码 5），不回退成本机组或空结果。

因此在 `demo` 是组、`http` 是条目时：

```text
nexcab service fe9:http   # 条目 http（tcp_port）
nexcab service fe9:web    # 条目 web（http_path）
nexcab service fe9:demo   # 组 demo
nexcab service fe9        # 远端节点 fe9 的全部共享服务
```

不带冒号的 `nexcab service <GROUP>` 仍先按本机组解析；只有本机没有该组、且目标能解析为远端节点时，才进入远端节点级查询。需要查询远端组或条目时使用冒号形式的明确目标。没有共享服务的节点在节点级输出节点行后显示明确的空状态提示（例如 `(no shared services)`），不返回空结果伪装成查询失败。

### 各层级输出示例

节点级 `nexcab service fe9`：

```text
remote: node-9fcb90ff alias=fe9 state=online
  group: demo (Demo)
    entry: 127.0.0.1:50000 id=echo (NexCab Demo TCP Echo) endpoint_type=tcp_port mode=auto state=active
    entry: http://127.0.0.1:5080/node:fe9/api/demo/ id=web (NexCab Demo HTTP) endpoint_type=http_path
  group: http-tcp (Demo HTTP over TCP)
    entry: 127.0.0.1:50001 id=http (NexCab Demo HTTP via TCP) endpoint_type=tcp_port mode=auto state=active
```

组级 `nexcab service fe9:demo`：

```text
remote: node-9fcb90ff alias=fe9 state=online
  group: demo (Demo)
    entry: 127.0.0.1:50000 id=echo (NexCab Demo TCP Echo) endpoint_type=tcp_port mode=auto state=active
    entry: http://127.0.0.1:5080/node:fe9/api/demo/ id=web (NexCab Demo HTTP) endpoint_type=http_path
```

条目级 `nexcab service fe9:web`（HTTP）：

```text
remote: node-9fcb90ff alias=fe9 state=online
  group: demo (Demo)
    entry: http://127.0.0.1:5080/node:fe9/api/demo/ id=web (NexCab Demo HTTP) endpoint_type=http_path
```

条目级 `nexcab service fe9:http`（TCP）：

```text
remote: node-9fcb90ff alias=fe9 state=online
  group: http-tcp (Demo HTTP over TCP)
    entry: 127.0.0.1:50001 id=http (NexCab Demo HTTP via TCP) endpoint_type=tcp_port mode=auto state=active
```

远端条目级输出保留节点上下文和所属组一行，避免单独打印端口或 URL 时丢失来源；TCP 映射的 `mode/state/last_error` 与总览一致，`last_error` 仍只在非空时显示。

离线远端节点仍可在节点/组/条目级查询中显示缓存目录，但节点行带 `(cached)`，条目地址带 `(unavailable)`；远端节点重名时按前述短 ID 后缀规则消歧。

需要在实现前确认：

1. 没有共享服务的远端节点是否在总览中省略，只在显式节点/组/条目查询时报告空状态（本提案建议总览省略、显式查询报告空状态）。
2. 离线远端节点是否默认保留缓存服务，还是只显示在线节点；本提案倾向上保留并用 `(cached)`/`(unavailable)` 明示。
3. 重名节点短 ID 后缀的具体格式和排序规则。
4. 远端条目级查询的旧 TCP 输出是否保留兼容别名或直接切换到新统一格式；若切换，需同步更新 CLI 测试和文档。

## 数据与接口影响

当前代码路径：

- [`ServiceRegistry`](../../../crates/daemon/src/services/registry.rs) 在启动时读取本机 `<home>/services/*.toml`，`service_list` 仅返回本机组。
- 节点目录协议 `DirectoryEntry` / `ServiceSummary`（[`crates/protocol/src/message.rs`](../../../crates/protocol/src/message.rs)）已经包含远端共享服务的 `entry_id`、`name`、`endpoint_type`、`endpoint`、`group_id`、`group_name` 以及健康状态 `status`，因此无需改变节点间目录消息格式。
- 远端目录投影持久化在 SQLite；当前管理查询 `node_list` 只提供节点状态，`tcp_mapping_list` 只提供远端 TCP 映射，本机 CLI 拿不到远端 HTTP 目录条目。
- 需要在管理协议中增加或扩展只读查询，返回远端节点的共享目录条目（并包含节点/组/端点/健康信息和必要的版本/错误边界），再由 CLI 与本机节点列表、TCP 映射列表合并成按节点展示的输出。管理协议属于受控接口，新增字段/响应需按[版本策略](../../../docs/protocols/2026-12-24-版本策略.md)处理兼容性和版本声明；旧 daemon 不支持时 CLI 应给出明确错误或降级提示，不能伪装成“远端没有服务”。
- 远端目录、节点、映射合并后仍需遵守管理帧 64 KiB 上限；超限不能截断伪造结果，应返回明确错误或分页/摘要策略，具体实现前核定。
- 不涉及本地 SQLite 格式变更，也不要求改变远端目录同步协议；主要改动集中在 CLI 展示、管理只读查询和对应测试/文档。

## 兼容性与体验边界

- 现有 `nexcab services` 的人类可读输出格式会改变；依赖逐行解析旧 `mapping:` 格式的脚本需要同步更新。当前没有稳定机器可读的 `services` JSON 契约，若后续需要脚本消费，另行设计 JSON 输出。
- 本机 `services <GROUP>` 详细字段保持不变，避免丢失配置排查信息。
- 节点显示名可能重复且可变更；短 ID 消歧和 URL 中的节点引用需要保证可复制、可定位。
- 离线缓存目录可能落后于远端最新服务；节点状态和 `(cached)` 标记必须明确，避免把缓存当作实时可用。

## 验收条件

1. 本机 + 远端共享服务同时存在时，`services` 按 `local:` 第一、远端节点随后、节点下按组和条目排序；不输出完整 64 位节点 ID。
2. 远端同时存在 `http_path` 和 `tcp_port` 时，两者都显示；HTTP 显示可访问的 `/node:<ref>/api<endpoint>` URL，TCP 显示本机映射端口、模式和状态。
3. 本机 HTTP 显示 `/api<endpoint>` URL，本机 TCP 显示直接端口和 `mode=direct`；默认列表不显示 `upstream`/`visibility`/`auth` 等配置细节，`services <GROUP>` 仍显示完整组详情。
4. 无别名、有别名、重名节点、离线缓存节点和健康状态正常的用例输出符合上述规则。
5. 远端 `http_path` 状态、本地映射状态与节点状态组合变化后，CLI 展示与实际访问结果一致（离线/不可用不伪装为可用）。
6. 管理协议错误、旧 daemon 不支持、响应超限等边界有确定行为，不产生不完整或误导性的服务列表。
7. `nexcab service <NODE>`、`nexcab service <NODE>:<GROUP>`、`nexcab service <NODE>:<ENTRY>` 分别打印节点级、组级和条目级结果；`http_path` 与 `tcp_port` 条目都支持条目级查询，组/条目同名时按既定优先级解析。
8. 无共享服务节点、缺失组/条目、离线缓存、重名节点和本地组优先等边界有确定输出或错误，不返回误导性空结果。
9. 新增/更新 CLI、管理协议、文档和回归测试；涉及命令输出变化时明确记录未验证的原生平台范围。

## 待决定

1. 默认列表是否隐藏本机配置字段（本提案建议隐藏，保留 `services <GROUP>` 详情），以及健康状态/`offline_reason` 的省略规则。
2. 无共享服务节点在总览中是否省略；离线节点是否默认显示缓存服务。
3. 重名节点短 ID 后缀格式、远端节点排序字段和管理协议扩展方式。
4. 远端条目级查询是否保留对旧 TCP 六字段输出的兼容选项，还是统一切换到节点/组/条目层级格式。
5. 输出变更是否需要同时提供 `--json` 形式供脚本稳定消费。
