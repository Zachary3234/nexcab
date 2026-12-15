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

[监听配置](architecture/2026-12-14-CAB-008-监听契约草案.md) · [停止协调](architecture/2026-12-14-CAB-008-停止与线程退出协调方案.md) · [设计约束](../.agents/notes/README.md)

[命令行](../crates/cli/README.md) · [客户端](../crates/client/README.md) · [守护进程](../crates/daemon/README.md) · [领域模型](../crates/core/README.md) · [网关](../crates/gateway/README.md) · [平台](../crates/platform/README.md) · [协议](../crates/protocol/README.md) · [传输](../crates/transport/README.md)

[Windows 原生验证](../tests/windows-validation/README.md) · [持续集成](../.github/workflows/ci.yml)
