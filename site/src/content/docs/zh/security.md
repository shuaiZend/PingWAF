---
title: 安全
description: 如何私密报告漏洞、哪些版本会收到安全修复，以及在把 PingWAF 暴露到互联网之前必须完成的加固步骤。
minutes: 8
---

## 漏洞报告

PingWAF 位于其所保护应用的请求路径上，因此它自身的安全漏洞与被保护站点的漏洞同等重要。请**私密**报告——切勿在公开 Issue、讨论或 Pull Request 中披露。

- **GitHub 私密漏洞报告（首选）：** [报告漏洞](https://github.com/shuaiZend/PingWAF/security/advisories/new)——私密、可跟踪，修复路径最快。
- **邮箱：** `security@pingwaf.com`，由至少两名维护者值守。PGP 公钥正在发布中；在指纹公布于此之前，请先发送纯文本摘要，我们会回复加密公钥。

请在报告中包含：受影响版本、运行模式（`all-in-one` / `server` / `agent`）、TLS 后端、复现步骤与攻击前提，并对 token、口令等敏感信息脱敏。我们会在 3 个工作日内确认收到，修复期间至少每周同步进展，并在修复发布后（或 90 天，以先到者为准）协调公开披露。完整政策见 [SECURITY.md](https://github.com/shuaiZend/PingWAF/blob/main/SECURITY.md)。

## 支持版本

| 版本 | 状态 | 安全修复 |
| --- | --- | --- |
| `0.32.x`（当前发布线） | 支持 | 是 |
| `0.31.x` | 仅关键修复 | 按需、尽力而为 |
| `0.30.x` 及更早 | 已停止支持（EOL） | 否 |

只有当前发布线保证收到安全补丁；安全修复随补丁版本发布，并在[更新日志](https://github.com/shuaiZend/PingWAF/blob/main/CHANGELOG.md)的 `### Security` 下列出。

## 隧道与信任边界

隧道连接器不会把凭据交给边缘：控制面签发短期 Ed25519 **会话令牌**（密钥由
`jwt_secret` 派生，默认 1 小时），边缘用规则包中的公钥校验签名、隧道 id 与有效期。
被截获的令牌会过期，也无法用于其他隧道。连接器固定边缘证书的 SHA-256。

一个隧道即一个信任域：任何服务该隧道所绑定站点的边缘都能向连接器请求其任意目标，
请按网段拆分隧道。吊销在边缘可连通控制面时收敛——下一次规则包即移除该隧道的公钥；
与控制面分区的边缘沿用最后一次策略，与本部署对规则本身的 fail-open 一致。删除仍被
源站池引用的隧道会返回 `409`（除非 `?force=true`），否则这些池会改为直连内网地址。

## 暴露前的加固

控制台出厂带有便于评估的默认值。在把实例暴露到不可控网络之前：

1. **凭据**——修改默认管理员口令；把 `PINGWAF_JWT_SECRET` 与 `PINGWAF_SECRET_KEY` 都设为 32 字节随机值；关闭自助注册（`PINGWAF_ALLOW_REGISTRATION=false`）；修改 PostgreSQL 默认口令。
2. **网络**——控制台（`9080`）绑定环回或私网，经 VPN/反向代理访问；gRPC（`9090`）只对 agent 主机开放；PostgreSQL（`5432`）绝不暴露公网。
3. **TLS**——为控制台上传正式证书或在其前面终止 TLS；为每个站点启用 HTTPS 与 HSTS；保持 gRPC TLS 开启。
4. **静态密钥**——`PINGWAF_SECRET_KEY` 用于加密通知渠道口令、AI Provider Key 与备份目标凭据；不设置时这些字段以明文存储。请单独备份该密钥——目前没有在线轮换。
5. **日志**——访问日志原样保存请求/响应头（含 `Authorization`、`Cookie`、`Set-Cookie`）与最多 8 KiB 的 body，默认保留 180 天。请把 PostgreSQL/Elasticsearch 视作凭据存储，并尽量缩短保留期。
6. **MCP 与 AI**——MCP 的 `write` key 等同于 fleet-wide 管理员凭据；`read` key 只能看到其属主拥有的站点。内置 AI 助手会把工具结果（站点、日志、WAF 事件、审计条目）发送给所配置的第三方 provider，仅在该数据允许离开部署时启用。

完整清单（含具体环境变量、备份步骤与轮换注意事项）见 [SECURITY.md](https://github.com/shuaiZend/PingWAF/blob/main/SECURITY.md#hardening-checklist) 与 [docs/deployment.md](https://github.com/shuaiZend/PingWAF/blob/main/docs/deployment.md)。

## 统一认证门户

多个站点共用同一个外部 OIDC Provider 时，可选的统一认证门户为它们提供一个统一登录页，
外部 Provider 只需注册一个回调地址。在 **Security Assets → Site auth → Unified
authentication** 中启用：填写门户的公开 origin（localhost 之外必须使用 HTTPS），选择
Password、OIDC 或 both，并让一个普通 PingWAF 站点的 upstream 指向环回地址上的门户
监听器（默认 `127.0.0.1:9081`，可用 `PINGWAF_UNIFIED_AUTH_ADDR` 覆盖）。应用站点随后
在 OIDC 配置中打开 **使用统一认证门户** 开关；内置 Provider 由系统内部关联，页面会显示实际认证源。外部 IdP 只需注册
`<portal-origin>/login/oidc/callback`。

监听器只绑定环回地址。它的限流器仅对 loopback 对端信任 `X-Real-IP`（其次是
`X-Forwarded-For` 最右一跳），因此前置代理必须覆盖这些头，不能透传客户端提供的值；
用 PingWAF 站点在前方时应把 `forwarded_headers` 设为 `replace` 或 `off`。登录方式、
Provider、issuer 或门户 origin 变化时会撤销受影响的会话。配置版本和备份会脱敏门户
主密钥与 ES256 私钥；没有 live 密钥时，恢复脱敏快照会被拒绝。信任边界和残余风险见
[统一认证威胁模型](https://github.com/shuaiZend/PingWAF/blob/main/docs/unified-auth-threat-model.md)。

站点的 OIDC 登录有自己的 Cookie 密钥。控制台可以自动生成 64 个小写十六进制字符（32 字节，256 bit 熵）；手动填写需为 16–256 个字符且不超过 256 个 UTF-8 字节，不限制字符集（支持 base64 的 `+ / =`、空格/标点及非 ASCII 字符）。保存后界面只显示掩码，无需在本地保存明文。
