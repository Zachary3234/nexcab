# nexcab 工程文档

[核心系统设计书](architecture/2026-12-11-nexcab-核心系统设计书.md)

按主题维护架构、接口、协议、开发和部署说明。新增文档时在此登记链接。

[能力与目标](development/2026-12-14-NexCab开发计划.md)

[双平台验收矩阵](development/2026-12-14-双平台验收矩阵.md)

## 接口

[本机管理协议](api/2026-12-14-本机管理协议.md)

[本机 HTTP 网关协议](api/2026-12-14-本机HTTP网关协议.md)

## 协议

[节点协议帧规范](protocols/2026-12-14-NexCab节点协议帧规范.md)

[协议版本兼容表](protocols/2026-12-14-协议版本兼容表.md)

[消息样本](protocols/samples/README.md)

## 运行与实现

[源码组织与维护建议](development/2026-12-17-源码组织与维护建议.md)

[远程目录版本倒退诊断与恢复](operations/2026-12-17-远程目录版本倒退诊断与恢复.md)

[服务健康与报告边界](architecture/2026-12-17-服务健康与报告边界.md)

[跨节点 HTTP 网关实现边界](architecture/2026-12-17-跨节点HTTP网关实现边界.md)

[TCP 服务共享映射与通信协议](architecture/2026-12-18-TCP服务共享映射与通信协议.md)

[监听配置](architecture/2026-12-14-本机HTTP监听契约.md) · [停止协调](architecture/2026-12-14-停止与线程退出协调方案.md) · [成熟库复用与 Hyper 适配验证](architecture/2026-12-15-成熟库复用与Hyper适配验证.md) · [设计约束](../.agents/notes/README.md)

[命令行](../crates/cli/README.md) · [客户端](../crates/client/README.md) · [守护进程](../crates/daemon/README.md) · [领域模型](../crates/core/README.md) · [网关](../crates/gateway/README.md) · [平台](../crates/platform/README.md) · [协议](../crates/protocol/README.md) · [传输](../crates/transport/README.md)

[Windows 原生验证](../tests/windows-validation/README.md) · [持续集成](../.github/workflows/ci.yml)

## 文档维护

根页只介绍产品目标、可用功能和快速开始。模块说明放在对应 crate，协议与目标设计按主题维护。实现过程和版本差异用 `git log` 查询，文档与代码注释不嵌入提交号或验收流水。

在仓库根目录准备 Node.js 20 或更高版本和 [文档检查依赖](../package.json)，为当前克隆启用 [提交前检查](../.githooks/pre-commit) 和 [提交消息检查](../.githooks/commit-msg)。

```sh
npm ci
git config --local core.hooksPath .githooks
node scripts/check-docs.js
```

[引用检查器](../scripts/check-docs.js) 读取整个 Git 暂存区。引用文档、源码和图片请使用仓内相对链接；文件名大小写需要一致。可链接 Markdown 标题或源码行号。文件名和各级标题禁用阶段、工单和评审轮次编号。仅在确需关联阶段时，在正文写明“阶段编号来自[2026-12-14-NexCab开发计划.md](development/2026-12-14-NexCab开发计划.md)”。引用目标和引用者可以一同暂存。未跟踪的文件不能作为依据。命令示例、运行时路径和设计论断仍需人工核实。

[跨节点协议与实现边界提案](architecture/2026-12-15-跨节点协议与实现边界.md)
