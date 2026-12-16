# Security Policy / 安全政策

## Supported Versions / 支持版本

| Version | Supported |
| --- | --- |
| `v1.6.x`（当前最新稳定版） | ✅ 支持安全修复 |
| `< v1.6.0` | ❌ 不再维护，请升级至最新版本 |

> 升级提示：`v1.6.0+` 将服务端代理密钥纳入 Windows DPAPI 加密存储，升级保存后请勿与旧版程序混用同一数据目录或降级运行。

## Reporting a Vulnerability / 安全漏洞反馈

如发现潜在安全漏洞、凭据泄露隐患、权限边界缺陷或第三方许可/供应链问题：

1. **请勿**在公开 Issue 或公开讨论区贴出含真实服务器 IP、SSH 凭据、节点链接或未修复利用细节的复现片段；
2. 请优先通过本仓库顶部的 **Security → Advisories → Report a vulnerability**（GitHub Private Vulnerability Reporting）私密提交报告；
3. 请附上受影响版本号（`ladder.exe version`）、操作系统版本、脱敏复现步骤以及预期与实际行为；
4. **响应预期**：维护者目标在收到有效报告后的 **7 个自然日**内确认收悉并反馈初步处置计划。

## Detailed Security Architecture / 完整安全架构说明

本项目的威胁模型、Windows DPAPI / NTFS ACL 保护、本地控制 API 鉴权、服务端最小权限与 SSRF 阻断、外部网络访问端点及部署后 VPS 宿主加固清单，详见 [`docs/SECURITY.md`](docs/SECURITY.md)。
