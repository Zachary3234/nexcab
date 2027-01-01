# 正式版本核对与受控分发

正式发布使用受保护的轻量稳定版本标签 `vX.Y.Z`，标签必须与工作区产品号一致。先在本地验收源码和打包配方。源码公开须另行授权。公开仓库及保护配置就绪、受保护的 `main` 已通过 CI 后，由发布负责人推送全新的轻量标签。这个操作授权同一标签运行自动出包、验包和公开 Release。

## 正式发布核对

准备每个发行版本时，按[发布说明编写规则](../../.agents/skills/nexcab-release/SKILL.md#编写发布说明)更新 [GitHub Release 正文](../../.github/RELEASE.md)，在冻结源码前随本版版本变更提交。正式的 `release`、`tag` 预检要求正文路径为普通文件，内容为有效 UTF-8 且至少含一个非空白字符。

1. 选择干净、完整、保留提交原始字节的检出。从仓库根运行下列检查。`FROZEN` 是源码树外的全新文件路径。负责人原样留存自动生成的冻结清单及本地验收结果。首次发行以选定的 `0.1.0` 源码为基线；后续版本按版本策略选定基线并核对变更声明。
2. 用 [Docker 本地打包](../build/README.md#打包与校验)内部验收。Linux 静态 musl 开发包与 Windows 交叉开发包分别检查归档、声明和两个程序的链接目标。Windows 的运行、安装及恢复证据按[平台验收](../../tests/README.md#平台与模拟边界)核对。可选 RC 用独立的程序和数据目录，留作内部验收。首发面向全新程序和数据目录，正式包由标签运行原生生成。适用场景见[安装指南](../../docs/guides/2026-12-24-首次部署与安装指南.md)和[恢复指南](../../docs/guides/2026-12-24-升级迁移与恢复指南.md)。
3. 核查拟公开的源码、可达历史、许可和敏感内容。获权后另行公开源码。确认所用版本和标签尚未占用，并按[仓库配置](#受控工作流输入)核对保护。冻结变量指向本次 `main` 的完整提交，确认该提交最新一次 `main` 推送触发的 CI 成功。查询失败或证据不足时暂停。

预检、推送和汇总复用与本次工作区发行版本一致的 `TAG` 值。

首次发行（干净 `0.1.0` 可用自身作基线）：

```sh
npm ci --ignore-scripts --no-audit --no-fund
TAG="v0.1.0"
FROZEN="/path/outside/source/frozen.json"
node scripts/checks/versions.js --mode freeze > "$FROZEN"
node scripts/checks/versions.js --mode release --tag "$TAG" --frozen "$FROZEN"
```

后续版本以待发布的 `v0.1.1` 为例。`BASELINE` 取经核定的祖先提交。触及受保护契约或样本时提供 `DECLARATION`，其余情况可省略 `--declaration`。

```sh
npm ci --ignore-scripts --no-audit --no-fund
TAG="v0.1.1"
FROZEN="/path/outside/source/frozen.json"
BASELINE="<approved-ancestor-commit>"
DECLARATION="/path/outside/source/declaration.md"
node scripts/checks/versions.js --mode freeze --baseline "$BASELINE" > "$FROZEN"
node scripts/checks/versions.js --mode release --tag "$TAG" --frozen "$FROZEN" --declaration "$DECLARATION"
```

本地开发包示例中，`REVIEW_OUT` 指向新建的内部输出目录。每条命令生成一个开发目标的原始包和旁车。Windows GNU 与正式 MSVC 包使用不同的工具链。已有合法 SDK 和 CRT 输入时，可按[许可说明](../build/README.md#windows-私有-sdk-与-crt)用 `--target windows-msvc` 走 xwin 交叉构建，Windows 原生运行仍须单独核对。

```sh
NEXCAB_DIST_DIR="$REVIEW_OUT" bash scripts/build.sh --docker --package --target linux-musl
NEXCAB_DIST_DIR="$REVIEW_OUT" bash scripts/build.sh --docker --package --target windows-gnu
```

## 版本检查

普通 PR 沿用工作区产品号和日常 CI。触及受保护契约或样本时提供三项影响说明。受保护工具的实际变化由负责人核对并在仓外保留 `freeze` 的原始输出。工具按精确文件差异和原始字节复核，不需要手工填写每个差异。详见[版本策略](../../docs/protocols/2026-12-24-版本策略.md#变更声明)。

| 模式 | 用途 |
| --- | --- |
| `dev` | 日常版本自查及 CI 的两个程序版本断言。已有开发程序可用 `--bin-nexcab`、`--bin-nexcabd` 指定。直接用 Cargo 前先准备 russh。 |
| `pr` | 用 `--baseline FULL_COMMIT` 或 `--frozen FILE` 至少提供一项受信基线输入。保护契约或样本变化须同时提供 `--declaration FILE`。 |
| `freeze` | 用 `--baseline FULL_COMMIT` 从指定祖先开始生成差异清单。干净的 `0.1.0` 首发可省略基线参数，选定提交即基线。外部清单保留原字节。 |
| `candidate` | 可选 RC 源码检查。输入 `--tag vX.Y.Z-rc.N`，要求干净检出及本地标签空缺。 |
| `release`、`tag` | 输入 `--tag vX.Y.Z`。前者检查拟用的本地标签空缺，后者检查轻量标签指向当前干净提交。两者均检查源码及工作区版本。 |

## 受控工作流输入

在原始、公开且非 Fork 的 GitHub 仓库启用 Actions，默认分支使用 `main`。用有管理权限的身份核实仓库和规则。GitHub 草稿可供有推送权的身份读取。配置时逐项确认有推送权的人员与自动化身份均属于受信发布范围。

- `main` 的生效规则禁止删除和非快进更新。冻结后保持 `main` 位于同一提交直到发布完成。
- 正式标签须由生效规则覆盖。用独立的创建规则只允许获准主体创建，改指和删除规则均无绕过者。标签范围可用 `refs/tags/v*`，排除列表为空。通过可读取绕过者的管理权限复核规则，并固定其 ID 和 `updated_at`。
- 核实下表中的变量，仅允许受信维护者修改。检查控制脚本、工作流及固定的 Action 版本来自本次冻结提交。仓库管理员先核实创建规则的获准主体及改指、删除规则没有绕过者。普通 Actions 令牌可能读不到 `bypass_actors`，控制器比对实际规则 ID、更新时间、范围及类型，并在能读取时核实改指、删除规则无绕过者。绕过者名单留在仓库管理界面。接口定义见 GitHub REST API 的 Repository rules 页面，运行检查见[发布控制器](github.js)。

| 仓库变量 | 值 |
| --- | --- |
| `NEXCAB_RELEASE_REPOSITORY` | 仓库全名，格式为 `owner/name`。 |
| `NEXCAB_RELEASE_REPOSITORY_ID` | 该仓库的十进制数字 ID。 |
| `NEXCAB_RELEASE_OWNER_ID` | 唯一获准推送正式标签的实际账号数字 ID。 |
| `NEXCAB_RELEASE_WORKFLOW_COMMIT` | 经本地验收且已通过最新主线推送 CI 的完整小写 `main` 提交 SHA。每次冻结核对实际 `main` 后设置。 |
| `NEXCAB_RELEASE_TAG_RULES` | 生效标签规则的 JSON 数组。每项含字符串 `id`、原样 `updated_at` 和 `types`。`types` 合计覆盖 `creation`、`update`、`deletion`，其中 `creation` 独占一个规则。 |

下例从已核定的两个规则提取三项数据。先将 `REPOSITORY`、`CREATE_RULE_ID`、`IMMUTABLE_RULE_ID` 填为实际仓库和两个规则的 ID，`RULES_FILE` 指向新文件。若改指和删除使用各自的规则，数组内分别保留两条。

```bash
(
  set -euo pipefail
  read_rule() {
    gh api "repos/$REPOSITORY/rulesets/$1" \
      --jq '{id: (.id | tostring), updated_at, types: [.rules[].type]}'
  }
  CREATE_PIN=$(read_rule "$CREATE_RULE_ID")
  IMMUTABLE_PIN=$(read_rule "$IMMUTABLE_RULE_ID")
  printf '[%s,%s]\n' "$CREATE_PIN" "$IMMUTABLE_PIN" > "$RULES_FILE"
)
```

核对数组只含已查明的规则 ID、更新时间及类型，然后设置变量。仓库重建、规则修订或负责人变化时重新核对仓库配置。普通 CI 的令牌只读，无制品上传。

```sh
gh variable set NEXCAB_RELEASE_TAG_RULES --repo "$REPOSITORY" < "$RULES_FILE"
```

### 远端操作

负责人确认当前检出与冻结提交完全一致，远端无精确标签或已占用发行，且无其他发布运行。若尚未设置 `FROZEN_COMMIT`，填入刚核准的 `NEXCAB_RELEASE_WORKFLOW_COMMIT` 值。先用 `git remote get-url --all origin` 和 `git remote get-url --push --all origin` 分别核对读取与全部推送地址，确认它们指向同一受信仓库，且只配置一个推送地址。仅在前置核对通过且获权时执行。

```bash
(
  set -euo pipefail
  test "$(git rev-parse HEAD)" = "$FROZEN_COMMIT"
  test "$(git remote get-url --push --all origin | wc -l)" -eq 1
  test "$(git ls-remote --exit-code --refs origin refs/heads/main | cut -f 1)" = "$FROZEN_COMMIT"
  remote_tag=$(git ls-remote --refs origin "refs/tags/$TAG")
  test -z "$remote_tag"
  git -c tag.gpgSign=false tag "$TAG" "$FROZEN_COMMIT"
  test "$(git cat-file -t "refs/tags/$TAG")" = commit
  node scripts/checks/versions.js --mode tag --tag "$TAG"
  git push --no-follow-tags origin "refs/tags/$TAG:refs/tags/$TAG"
)
```

[Release 工作流](../../.github/workflows/release.yml)响应新建稳定版本标签 `v*.*.*` 的推送，标签须与工作区版本一致。它核对推送者、标签、仓库、规则和最新主线 CI，在同次运行中锁定草稿，调用[原生打包](../../.github/workflows/package.yml)。各平台构建作业传出验回的原包摘要和大小，发布端在写入汇总件前核对草稿原件与构建验回一致。保留该运行 ID、尝试号、提交、树和 Release ID。发布后的匿名回读失败按[中断处理](#中断处理)核对实际状态。

## 汇总双平台原包

标签工作流从冻结提交分别在 Linux 静态 musl 和 Windows MSVC 静态 CRT 环境原生构建一次，实读两程序的版本。草稿先接收每平台的原始归档及旁车。离线容器再校验实际二进制、包成员、来源和锁文件，生成 `SHA256SUMS` 与 `summary.json`。草稿正文保留原有运行身份标记。六份原件验回后，发布控制器在同一次 PATCH 中用冻结提交的 `.github/RELEASE.md` 填入正文并公开同一个 Release，随后匿名核对公开正文与冻结文件一致，并下载比对六件原件。Linux 与 Windows 各保留一份原包。本地复核两平台原生正式包时，可使用同一个[汇总脚本](summary.js)。在具备 ELF 和 PE 检查工具的 Linux 环境，从相同源码运行。两个输入目录各自只放一份包和旁车，`BUNDLE` 须是输入目录之外、尚未创建的目录；可用 `--inputs-sha256` 比对源码输入摘要。

```sh
node scripts/release/summary.js --channel release --version "${TAG#v}" \
  --commit "$FROZEN_COMMIT" --tree "$(git rev-parse 'HEAD^{tree}')" \
  --linux "$LINUX" --windows "$WINDOWS" \
  --inputs-sha256 "$INPUTS" --out "$BUNDLE"
```

## 中断处理

先只读核对指定运行、轻量标签、实际 Release 是否公开、Release ID、正文和资产清单。仍为草稿时核对正文的原有运行身份标记，已公开时核对正文与冻结文件一致。可以用以下命令查询已确认的 `DRAFT_ID`。控制接口以实际远端状态为准，接口定义见 GitHub REST API 的 Releases 页面。

```sh
gh api "repos/$REPOSITORY/releases/$DRAFT_ID" --jq '{id,tag_name,target_commitish,draft,body}'
gh api --paginate "repos/$REPOSITORY/releases/$DRAFT_ID/assets?per_page=100" \
  --jq '.[] | {id,name,state,size,digest}'
```

- 仅当同一运行尚未上传两份汇总件中的任何一份（`SHA256SUMS` 和 `summary.json` 均缺席）、草稿身份及已上传文件均无异常且保护与冻结状态一致时，原负责人可在该运行选择 **Re-run all jobs**。若重新构建的原包及旁车与草稿已有文件不一致，阶段步骤会拒绝覆盖，应保留现场并人工核对。跳过单独重跑失败作业的选项。
- 汇总件已存在、草稿出现未知或不完整资产、字节失配，或发布结果不确定时，停在只读检查。公开后先匿名核对正文和六件是否完整且与冻结正文和验收记录一致。保留草稿、原件、日志和标签，不删除、覆盖、改指或重新推送标签。无法恢复时按[分发和撤回](#分发和撤回)处置。

## 分发和撤回

从已公开并可匿名验证的 Release 下载两个原包及各自的摘要材料。用户安装前从独立可信渠道取得归档摘要，再按[安装指南](../../docs/guides/2026-12-24-首次部署与安装指南.md#离线分发包)核对。

发现坏包先阻止继续分发，保全原件、摘要、运行和标签记录，按版本及平台通知用户。撤回须另行授权，撤回的版本与标签永久占用。首发无可用前版时保全数据，无法证明恢复安全则保持停服。见[升级与恢复指南](../../docs/guides/2026-12-24-升级迁移与恢复指南.md)。

### 正式后继

正式前版须已公开、匿名可验证且未撤回。后继使用实际前版和最终新包验证互通或明确拒绝、迁移和失败恢复。工作流受理与工作区版本一致的稳定版本标签 `vX.Y.Z`。

下一发行采用一次性核准的产品号 `0.1.1`，其余发行继续遵循[版本策略](../../docs/protocols/2026-12-24-版本策略.md)。工作区产品号在准备发行时同步，正式发布及原包验收按本页流程执行。

[正式升级声明](../lib/upgrade.js)按目标版本逐项限定来源和格式。打包写入清单，双平台汇总要求逐字段相等。当前预设路径适用于从正式 `0.1.0` 升级到正式 `0.1.1`。只替换程序和维护文件，数据库保持 NXCB v1，沿用已登记的配置和 home。按[升级指南](../../docs/guides/2026-12-24-升级迁移与恢复指南.md#正向升级)调整现有 CLI 脚本。

## 第三方声明

两原生包随附的 DEPENDENCIES.md 由 [Cargo 依赖声明](../build/packaging/THIRD-PARTY-NOTICES.txt)和[标准库与原生运行库声明](../build/packaging/TOOLCHAIN-NOTICES.txt)组成。换工具链、依赖、特性、构建目标或补丁时，在 Linux 用固定 Rust 工具链和 `rust-docs`，离线备齐四个 x86_64 目标的 Cargo 缓存及 russh 原始归档。

```sh
node scripts/release/notices.js
```

工具用 `cargo tree --locked --offline --edges normal` 读取四目标依赖并集，按锁和上游归档摘要核证。更新 Cargo 声明时先用 `--print rust` 生成草稿。另从链接记录、经摘要验证的 `rust-src`、`library/Cargo.lock` 与 `library/vendor` 追踪实际纳入的标准库、CRT 和启动对象及其许可。Linux 两程序须为无 ELF 解释器及共享库依赖的 x86_64 静态 PIE。Windows 分别核对两程序的 DLL 导入、链接映射、静态 VC CRT 与 UCRT 和系统 DLL。复核许可文本、署名及索引后重打受影响的包。Windows GNU 开发包另核对 [MinGW-w64 声明](../build/packaging/MINGW-NOTICES.txt)。

## Linux 快照单包预检

在 Git 工作区外用已核定的源码归档生成 Linux 开发包。用独立取得的摘要核对归档、成员及清单版本。

```sh
node scripts/release/preflight.js "$ARCHIVE" "$SHA256"
```

## Windows 快照冷构建

在 Windows x64 原生 MSVC 会话中分别解开同一份经校验的源码归档，使用相同工具链与受信缓存，隔离两轮的源码、临时、目标和输出目录。映射 MSVC 长路径和可能的 8.3 短路径，配置 Rust 路径映射与 `/Brepro`，按[打包与校验](../build/README.md#打包与校验)用 `dev` 渠道静态 CRT 打包。无 Git 元数据的快照程序显示 `+dev.unknown`。核对两个程序的版本、DLL 导入和归档路径字节，再比较原始 ZIP 和旁车。见[独立复构经验](../../.agents/notes/knowledge/2026-12-30-跨平台静态链接与可复现构建经验.md#隔离两轮构建)。
