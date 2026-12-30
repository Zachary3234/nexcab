---
name: nexcab-build
description: 从 NexCab 源码编译程序、制作开发包、准备离线输入，排查原生与容器构建、静态链接及复构差异。
---

# 构建与打包

先确认要交付程序、开发归档还是受控制品。默认用 dev。优化构建不改变渠道。涉及候选或正式制品先按 [nexcab-release](../nexcab-release/SKILL.md) 核实来源与授权。

## 选入口

从仓库根目录运行 [Bash](../../../scripts/build.sh) 或 [PowerShell](../../../scripts/build.ps1) 入口。工具版本、环境参数和命令以[源码构建指南](../../../docs/development/2026-12-30-源码构建与自动打包.md)为准。

| 目标 | 优先选择 |
| --- | --- |
| 查看环境 | `bash scripts/build.sh --check` 或 `.\scripts\build.ps1 -Check`。容器预检要求已有镜像 |
| Linux 本机开发 | 原生 GNU，打开发包可显式选 `--target linux-gnu`。静态 musl 归档用 `bash scripts/build.sh --docker --package` |
| Windows 原生 | 在 x64 开发终端用 `.\scripts\build.ps1 -Native`，日常编译默认动态 CRT。静态归档用 `-Crt static -Package` |
| Linux 上生成 Windows 开发包 | 按[容器说明](../../../docs/development/2026-12-30-源码构建与自动打包.md#容器环境)选 [Compose](../../../scripts/build/compose.yaml)  服务。用 `bash scripts/build.sh --docker --target windows-gnu --package` 选择 MinGW-w64，无需微软组件。将目标改为 `windows-msvc` 选择 `windows-xwin`。只报告静态核验结果 |

要求特定环境时显式选择。自动模式只在原生预检缺工具或版本不符时尝试容器。编译或验包失败先查首个错误。直接调用 Cargo 前先完成 [russh 准备](../../../scripts/build/prepare-russh.js)，二者不可并行。

## 缓存与输出

- 离线按[离线准备](../../../docs/development/2026-12-30-源码构建与自动打包.md#离线准备)逐项核对原始归档、锁定依赖、所选服务的镜像和缓存。区分工具离线参数和容器网络隔离。缺件时列出缺口，保留离线约束。
- 仅 `windows-xwin` 交叉构建按[私有输入说明](../../../docs/development/2026-12-30-源码构建与自动打包.md#windows-私有-sdk-与-crt)核对许可、实际头文件和库。不得代为接受许可或把 SDK 缓存带入源码、公开镜像或安装包。
- 直接用 Compose 构建关联工作树时核实公共 Git 目录挂载。为重打包选择独立输出目录，避免覆盖旧包或清掉缓存。以日志中的实际路径确认本次两个程序和归档。

## 判断产物

按[打包与校验](../../../docs/development/2026-12-30-源码构建与自动打包.md#打包与校验)用原包和同名旁车验包。分别检查两个程序的架构、Linux ELF 解释器与共享依赖或 Windows PE 导入。区分系统 DLL 与额外运行库，原生环境再核对两个程序的版本输出。

若[独立复构](../../notes/knowledge/2026-12-30-跨平台静态链接与可复现构建经验.md)有差异，保留两轮原件。先比来源、锁、工具链和程序字节，再查归档成员、权限、时间戳及压缩参数。说明实际构建渠道、目标、输出、摘要和未运行的平台检查。
