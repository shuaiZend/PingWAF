# PingWAF 用户指南（关键章节中文镜像）

> **本文是英文 [`docs/user-guide.md`](../user-guide.md) 的同步镜像，只覆盖关键
> 章节，不是全文翻译。** 两处不一致时，**以英文版为准**。章节标题保留英文原文，
> 便于对照；小节内的「详见」链接指向英文原文或 API 参考对应锚点。
>
> 注意：「证书链接幂等」「`cpu_source`」以及响应替换的 `br`/`zstd` 支持
> 属于 **Unreleased**（见 [`CHANGELOG.md`](../../CHANGELOG.md)）行为；英文版
> 现已同步这些变更，本镜像与之保持一致。

## SSL Certificate Management（SSL 证书管理）

### 新建站点的默认证书

新建站点默认 **HTTPS 开启 + 控制面生成的自签名证书**（覆盖站点全部主机名）。
握手能成功，但浏览器不信任该证书，`https://<域名>` 会告警，直到换成公共证书。
站点页现在会用横幅提示；证书本身在 **SSL** 页管理。

要签发公共可信证书：

- **ACME（Let's Encrypt）** —— 先把终结 TLS 的边缘节点标记为 ACME 签发者
  （**Agent → 节点 → 设为签发者**，或 `PATCH /api/v1/agents/{id}` +
  `{"acme_issuer": true}`），再为站点新建 ACME 证书（HTTP-01，勾选立即启用）。
  远程 agent 默认是消费节点；不标记则 ACME 材料会被规则包剥离，站点继续用自签
  叶证书兜底。
- **上传** —— 在 **SSL → 新建证书** 上传 PEM 证书链及匹配的私钥。叶证书放在
  首位，且至少包含一条 DNS SAN。上传后，控制台展示服务端从叶证书读取的域名。

在替换证书就绪前，自签叶证书会继续兜底（issue #132），HTTPS 不会中断。详见
[SSL Certificate Management](../user-guide.md#ssl-certificate-management)。

站点列表新增 HTTPS 状态列（自签名 / 可信 / 申请中 / 失败 / 未启用），点击可直达
该站点的 SSL 页。Agent 的「站点范围」不仅决定规则包大小，也决定**该节点为哪些
站点终结 TLS**；「全部站点」表示部署内全部站点（带 `target_tags` 的站点仍按标签
匹配），下发只和 Agent 绑定、不按站点创建者过滤。管理员可把任意站点分配给任意
节点；控制台非管理员的站点可见范围仍由 `sites.user_id` 决定。「管理站点」弹窗里
每个站点旁会显示其 HTTPS 状态。反过来，
站点详情的 **SSL** 页也提供同一组绑定：列出全部节点、勾选即把该站点分配给
节点，并可就地选择该证书的**签发节点**（`acme_issuer_agent_id`）。「全部站点」
的节点会被自动包含、无法从站点侧单独移除，需先到 Agents 页改为「指定站点」。
同一站点由多个节点服务时，请把域名解析到这些节点（多 A 记录或负载均衡）。Agent 详情页
新增「站点与证书」区：ACME 角色开关、依赖此节点的证书，以及「没有可用签发节点」
时的就地修复入口。ACME 申请对话框在提交前会做就绪检查（站点 / 邮箱 / 签发节点 /
验证方式），缺签发节点时可直接把某个服务该站点的消费节点设为签发者。

### 按标签下发（Agent tags / Site target_tags）

给 Agent 打标签（Agents → 节点 → 标签，或 `PATCH /api/v1/agents/{id}` +
`{"tags": ["region:hk"]}`），再在站点的 **Basic → 下发范围** 里从「跟随节点
站点范围」切到「按标签下发」，填入一个或多个标签（`PUT /api/v1/sites/{id}` +
`{"target_tags": [...]}`）。命中**任一**标签的节点会收到该站点的整包配置：
WAF/缓存/路由规则、TLS 姿态与证书。

`target_tags` 非空时优先于节点侧的站点范围，新扩容的节点只要带上标签就自动加入
集群；为空则保持原有行为。站点 SSL 页在标签模式下改为只读摘要，管理站点弹窗里
这类站点不可手动勾选。标签变更会重推受影响节点的整包配置（失去命中的节点会移除
该站点），0 匹配时界面会告警且站点不会被下发。

### Upload without a site, bind later

管理员可以**不带站点**上传证书——适用于 PEM 已在手、同一张证书（泛域名或多主机
名 SAN 证书）要服务多个站点的场景。证书落地为**未绑定**状态：没有属主站点、
没有边缘节点在用，`status` 跟随自身有效期。之后：

1. **上传** —— `POST /api/v1/certificates`，带 `cert_pem` 与
   `key_pem`（不带 `site_id`）。
2. **逐个绑定站点** —— `POST /api/v1/certificates/{id}/bindings`，带
   `{"site_id": "…"}`。证书不覆盖站点主机名时绑定失败（`400`，列出未覆盖的
   **站点**主机名；证书多出的 SAN 无妨）；站点已拥有该证书时 `409`；幂等——
   重复绑定不改变任何状态。
3. **解绑** —— `DELETE /api/v1/certificates/{id}/bindings/{site_id}`；证书仍是
   该站点当前 TLS 选择时被 `409` 拒绝。

每个证书响应以 `bound_sites` / `bound_count` 展示结果。未绑定证书不能用 ACME
（签发与续期在边缘运行，由承载证书的站点驱动）；仍有绑定的证书删除被 `409`
拒绝，无绑定后立即可删。站点侧的替代入口仍然可用：从站点 SSL 设置的选择器里
发起链接，见 [Sharing certificates between sites](#sharing-certificates-between-sites)。
详见：[Upload without a site, bind later](../user-guide.md#upload-without-a-site-bind-later)。

### Certificate lifecycle

证书在四个状态间流转，每个状态决定你可以对它做什么：

```
              带 site_id 上传              不带 site_id 上传
                     │                            │
                     ▼                            ▼
            ┌─────────────────┐          ┌─────────────────┐
            │  Owner（属主）  │          │  Unbound（未绑定）│
            └─────────────────┘          └─────────────────┘
                     │                            │
        绑定其他站点  │ 共享                       │ 绑定第一个
                     ▼                            │ 站点
            ┌─────────────────┐                    │
            │  Shared（共享）  │ ───────────────────┘
            └─────────────────┘
                     │
   某站点（属主或    │ 站点 SSL 页选择
   已链接）选择其    ▼ 其为 TLS 证书
   为 TLS      ┌─────────────────┐
               │   In use（使用中）│
               └─────────────────┘
```

- **Unbound（未绑定）** —— 不带站点上传（`site_id: null`，`bound_count: 0`）。
  没有边缘在用；ACME 与 `activate` 被拒（`400`），因为二者都是站点级操作。
  任何时候都可删除（`204`），或绑定站点投入使用。
- **Owner（属主）** —— 证书创建时所在的站点。这正是把证书绑定*回*该站点被拒
  （`409`）的原因：它已经拥有它。属主同时驱动续期与 ACME 记账。
- **Shared（共享）** —— 通过证书绑定共享给其他站点（`bound_count` 只统计这些
  **共享站点，不含属主**）。
- **In use（使用中）** —— 至少一个站点已把该证书选为 TLS 证书。这可以是属主
  自己的选择，因此证书可以没有任何共享绑定而处于使用中。

**推荐操作顺序**（控制台引导的同一序列）：

1. **上传** —— 带站点（`Sites → [site] → Certificates → Add`）或不带站点
   （见 [Upload without a site, bind later](#upload-without-a-site-bind-later)）。
2. **绑定** —— 从证书的绑定对话框。自己的站点显示 **owner** 徽标：不可勾选、
   没有解绑按钮。其他站点要么已绑定（可解绑，附带「站点将回退到自身证书或无
   HTTPS」的确认提示），要么可绑定——绑定会校验证书覆盖站点主机名，未覆盖的
   以 `400` 列出。一次绑定多个站点时逐个提交：成功保留，失败以
   `site — reason` 列出，全部成功才关闭对话框。
3. **解绑（409 处理）** —— 证书仍是该站点当前 TLS 选择时被 `409` 拒绝。先去
   该站点的 SSL 页，切换到另一张证书或清除选择，再回来解绑。解绑一个只通过
   链接使用该证书的站点，会让它回退到自身证书材料——或完全没有 HTTPS，这正是
   确认提示存在的原因。
4. **删除** —— 仍有站点选择该证书**或**仍有绑定授予它时被 `409` 拒绝。删除
   对话框先查询证书的 usage：若有站点在使用或已链接，列出受影响站点，按钮变为
   **Go handle**，带你到第一个阻塞站点的 SSL 页。usage 查询本身不可用时，删除
   被保守拒绝而不是放行。没有任何站点选择、没有绑定后，删除立即生效（`204`）。

详见：[Certificate lifecycle](../user-guide.md#certificate-lifecycle)；
`409` 的服务端语义见
[API 参考的证书章节](../api.md#certificates)（含
[GET /certificates/{cert_id}/usage](../api.md#get-certificatescert_idusage)）。

### Hurricane Electric DNS-01

添加或续期 ACME 证书时，选择 **DNS-01** 和 **Hurricane Electric**（`he`）。
使用专用的 dns.he.net 账户，填写 `username`，并优先将 `password` 设为
`$ENV:HE_Password`。在签发进程的环境中设置 `HE_Password`。
启用双重验证（2FA）的账户无法使用此表单登录。

直接填写的登录密码会以明文存入数据库的 `acme_dns_config`，可能出现在
API 响应和备份中，并随配置发送给签发 agent。独立运行 Pingap 时，
`dns_service_url` 中的字面密码会以明文写入配置文件或 etcd。
该提供商通过 dns.he.net HTML 管理表单操作 TXT 记录，仅提供尽力支持。
页面改动可能导致区域发现或记录操作失败。

### Sharing certificates between sites

一张泛域名或多主机名证书可以服务多个站点。证书保持唯一**属主**（创建时所在的
站点）；其他站点*链接*到它来使用：

在站点的 **SSL Settings** 页管理（证书选择器）：「链接证书」选项列出可用的
证书，已链接的证书在同一选择器中带共享标记显示。

- **链接** 列出你可读站点拥有、本站点既不拥有也未使用的证书。站点已拥有时失败
  于 `certificate already belongs to this site`。
- **重复链接是幂等的**：同一证书已链接时再次调用返回 **200** 与完整装饰的证书
  对象（首次创建为 `201`），不再报 `409`；仅当站点**拥有**该证书时仍是 `409`。
- **选择** 已链接的证书与自有证书完全一致——SSL 设置选择器同时显示两者，共享的
  带标签。
- **解除链接** 在证书是该站点当前 TLS 证书时被拒
  （`certificate is the site's current TLS certificate; clear or replace it
  first`）——否则站点会静默失去 HTTPS。先清除证书选择（或换一张）。
- **回退服务**：未选择证书、也无内联 PEM、ACME 订单或自签名证书的站点，会自动
  服务覆盖其主机名最多的已链接证书——一张都不覆盖的会被跳过并告警，而不是被
  服务。注入的证书不参与续期：服务非自有证书的站点 ACME 保持关闭。

**属主模型的意义：** 续期、ACME 记账与配置备份都挂在属主站点上，证书只续期一次，
所有已链接站点自动拿到新材料。**谨慎共享**：被链接站点会服务相同的主机名，只把
证书链接给这些主机名的合法承载者。
详见：[Sharing certificates between sites](../user-guide.md#sharing-certificates-between-sites)。

## Origin Pools & Routes（源站池与路由）

### 反向代理信任（Reverse-Proxy Trust）

站点位于 CDN 或反向代理（Cloudflare、nginx、负载均衡）之后时，TCP 对端是代理而非
访客。在 Basic 页开启「反向代理信任」后，客户端 IP 从可信请求头解析：

| 设置 | 说明 |
|------|------|
| 前端存在 CDN / 反向代理 | 开启基于请求头的客户端 IP 解析 |
| 信任的请求头 | 承载客户端 IP 的请求头。默认 `X-Forwarded-For`；`CF-Connecting-IP`、`X-Real-IP`、`True-Client-IP` 为预设，**自定义…** 可填 CDN 实际设置的任意头（如 `cdn-src-ip`） |
| 仅信任最近一跳 | 只取 `X-Forwarded-For` 最右侧的值，其余丢弃；对其他请求头不生效 |
| 代理信任 IP 范围 | 允许设置可信头的直连地址/CIDR（或 IP 组）；留空表示完全不信任 |

开启后，IP 拉黑、CC 防护、访问规则与日志中的客户端 IP 均取自该头。只有**所有**请求
确实经过代理时才可开启，否则访客可自行伪造该头冒充 IP。

**自定义信任头。** CDN 不使用四个预设之一（例如设置的是 `CDN-Src-IP`）时，选择
**自定义…** 并填入头名：保存时去空格并转小写，必须是长度不超过 64 的合法 HTTP
请求头名，且按**单值**读取——同一请求出现两次该头时回退为 TCP 对端地址。无法承载
客户端 IP 的名称会以 `400` 拒绝：逐跳与分帧头（`connection`、`transfer-encoding`、
`host`、`content-length` 等）、凭证类头（`authorization`、`cookie`、`set-cookie`）
以及标准 `forwarded` 头。`forwarded` 被拒是因为数据面不解析其 `for=` 语法；请改用
`X-Forwarded-For`（同样的信息、事实标准格式）。清空该字段（或关闭信任）会重置为
`X-Forwarded-For`。

**必须配置可信对端。** 只有直连 TCP 对端落在信任范围内时该头才被采信；其他连接一律
使用自身地址、忽略该头。因此：

- 范围要列出真正连到边缘的那一跳——Cloudflare 前端用内置 IP 组，内部负载均衡用其
  所在子网。
- 范围应尽量收窄。过宽的范围（`0.0.0.0/0`、整个云区域）会让其中任意主机伪造该头、
  冒充访客 IP，IP 拉黑与 CC 防护随之失效。

控制台要求开启反向代理信任前至少配置一个生效范围（手填条目或非空的 IP 组），也会
拒绝覆盖所有地址的范围（`0.0.0.0/0`、`::/0` 以及 IPv4 映射的 `::ffff:0.0.0.0/96`），
API 同步校验；数据面会忽略旧数据中残留的这类范围。任何能直连到边缘的公网客户端都可
自行发送转发头，因此全地址范围永远不安全。

### 出站代理头（Forwarded headers）

「信任代理头」决定本代理**采信**什么；「代理头转发」决定源站**收到**什么，
两者在 Basic 页独立设置：

- **追加（默认）**：`X-Forwarded-For` = 可信链 + 本次 peer，客户端伪造的前缀先被
  丢弃；同时发送 `X-Real-IP`、`X-Forwarded-Proto/Host/Port`。
- **替换**：丢弃入站 `X-Forwarded-For`，只写本次解析出的客户端 IP；其余标准头照发。
- **不发送**：移除入站 `X-Forwarded-For`、`X-Real-IP` 与 `Forwarded`，不添加任何值。

新站点默认「追加」。客户端自带的 `Forwarded` 始终被移除；只有直接对端在信任范围内
时，入站链才会被采信。

### Routes

路由按路径把请求分派到不同池；未匹配流量走默认池。

| 字段 | 说明 |
|-------|-------------|
| 规则名 | 路由标签（如 `api-to-dedicated-pool`） |
| 匹配 | `Prefix`、`Exact` 或 `Regex` |
| 路径 | 以 `/` 开头（如 `/api`），或正则（如 `^/static/.*`） |
| 优先级权重 | 1–60000；留空使用自动权重（exact 1024 / prefix 512 / regex 256） |
| 目标池 | 接收匹配流量的池 |
| Upstream host | 可选；覆盖该路由上游看到的 `Host` 头。空 = 转发客户端的 `Host`（历史行为） |
| 启用 | 不删除即可开关路由 |

`/` 上的前缀路由会被拒绝：会与默认池兜底冲突。

**Upstream host.** 路由的池对接按 `Host` 路由的虚拟主机时填写——例如指向
`google.com` 的镜像路由：不覆盖的话上游看到你的站点域名并返回 404。取值必须是
裸主机名（至多 253 字节，不允许 scheme `://`、路径 `/`、空白或控制字符；接受
端口）。同一路由的其他改写开关：**Strip path prefix** 移除匹配前缀
（`/api/users` → `/users`）；**Rewrite path** 用固定值替换**整个**转发路径，两者
同时设置时 rewrite path 胜出；query string 均保留。`strip_prefix` 只对
`match_type: "prefix"` 路由生效，其他匹配类型组合会 `400`。精确语义见
[API 参考的 Path rewriting](../api.md#path-rewriting-strip_prefix--rewrite_path)
与 [Upstream Host override](../api.md#upstream-host-override-upstream_host)。
详见：[Routes](../user-guide.md#routes)。

## System 节点视图（System node view）

> 英文版用户指南暂无对应小节；本节对应英文 API 参考的
> [GET /system/nodes](../api.md#get-systemnodes) 与控制台 **/system** 页面
> （仅管理员，从账户下拉进入）。

`GET /api/v1/system/nodes` 一次返回机队视图：控制面进程计数器（`control`）+
每个已注册 agent 一行（`agents[]`，按 `name` 排序，轮询时表格不重排）。

**agent CPU 的口径（Unreleased 新增 `cpu_source` 字段）：**

| `cpu_source` | 含义 |
|---|---|
| `probe` | 来自 agent 主机探针的 **5 秒区间差分**样本——瞬时读数，且跨 agent 版本可比（探针口径一致）。轮询之间数值可能剧烈波动，这是预期行为 |
| `heartbeat` | 无探针样本时回退到心跳值。注意：0.28.3 之前的心跳值是**自启动以来的平均**，与探针口径不同，横向比较旧 agent 时要留意 |
| `none` | 探针与心跳都没有读数（`cpu_percent` 为 `null`） |

编排告警或画图时按 `cpu_source` 分组解读：`probe` 与 `heartbeat` 数值不可直接
混排。其余字段沿用既有口径——控制面尚不知道的字段以 `null` 而非 `0` 表达；
`agents.memory_bytes` 在 agent 首次心跳之前携带主机总内存（注册清单值），之后是
探针的使用内存（既知漂移，尚未修复）。新增 `process_rss_bytes`（Unreleased）是
agent 进程自身的 RSS，区别于整机内存；旧版 agent 不上报该字段，响应中为 `null`
（未知，不是 0）。`boots[]` 记录控制面启动史：相邻两行的
间隔即上一进程存活时间；**几分钟内多次启动通常意味着容器被循环杀死**，而一周前
的一次启动只是正常发版。
详见：[GET /system/nodes](../api.md#get-systemnodes)。

## Console & Site Authentication（控制台认证与站点认证）

### 统一认证门户

多个业务站点需要共用同一套登录页面和外部 OIDC 身份源时，使用统一认证门户，让外部 IdP 只登记一个回调地址。在 **站点认证 → 统一认证** 中：

1. 启用并填写门户域名（例如 `sso.pingwaf.local`；生产环境必须使用 HTTPS，HTTP 仅允许 `localhost`/回环地址用于本地测试），选择登录方式（账号密码、外部 OIDC 或两者）。
2. 门户内部默认监听 `http://127.0.0.1:9081`，可用 `PINGWAF_UNIFIED_AUTH_ADDR` 覆盖，但只允许回环地址。像添加普通应用一样新增一个站点，把门户域名反向代理或上游指向该地址；门户默认只监听控制面本机，远程 Agent 场景需要同机部署或通过隧道/端口转发访问。
3. 外部 OIDC 身份源只需要登记门户的回调地址 `<门户域名>/login/oidc/callback`。
4. 之后在业务站点的 OIDC 配置中打开 **使用统一认证门户** 开关；内置提供方由系统内部关联，页面会显示门户实际配置的认证源。关闭开关会恢复切换前选择的外部身份源（按站点在当前浏览器中记住）。业务站点回调地址必须使用 HTTPS（仅回环开发允许 HTTP）；若 TLS 在 Nginx/负载均衡终止、使用非默认端口或反向代理改写了 Host，请在站点 OIDC 配置中显式填写 `redirect_url`。
5. 使用账号密码登录时，先在 **访客账号** 中创建账号并在站点授权中授权给目标业务站点；禁用账号或撤销授权会在下一次登录/授权时被拒绝。
6. **反向代理与限流信任边界。** 门户只监听回环地址，客户端地址优先取 `X-Real-IP`，否则取 `X-Forwarded-For` 最右侧一跳；两个头缺失或格式非法时退回 TCP peer。前置反向代理**必须用连接真实地址覆盖**这些头，禁止透传客户端输入。如果门户域名由 PingWAF 自身的数据面站点承载，请把该站点的 `forwarded_headers` 设为 `replace`（或 `off`），并正确配置受信代理范围/请求头，让数据面写入解析后的客户端 IP；否则攻击者可能轮换伪造请求头绕过门户限流。Nginx 示例：

   ```nginx
   server {
     listen 443 ssl http2;
     server_name sso.pingwaf.local;
     # ssl_certificate / ssl_certificate_key ...
     location / {
       proxy_pass http://127.0.0.1:18080; # PingWAF 数据面中指向门户内部的站点
       proxy_set_header Host $host;
       proxy_set_header X-Real-IP $remote_addr;         # 必须覆盖，禁止透传客户端输入
       proxy_set_header X-Forwarded-For $remote_addr;   # 直接覆盖，或在可信代理链上追加
       proxy_set_header X-Forwarded-Proto https;
       proxy_set_header X-Forwarded-Host $host;
     }
   }
   ```

   没有有效可信代理头时门户限流会使用回环 peer 地址，所有此类请求共享同一限流桶；门户限流只作为入口限流的补充，不能替代粗粒度登录限流。

仍有已启用 OIDC 门控且登录方式包含身份提供方（`oidc`/`both`）的站点使用内置提供方时不能关闭统一认证，需先将这些站点改为仅站点访客账号（`local`）或关闭 OIDC 认证。统一认证设置已纳入配置版本与加密备份：配置版本/API 输出会脱敏 `client_secret` 与 `private_key_der_b64`，回滚配置版本时保留当前运行中的密钥；加密备份会加密保存完整设置。若在全新数据库恢复缺少这些密钥的脱敏快照会被拒绝，请使用加密备份或重新保存统一认证配置。关闭某种登录方式（如 `both` 切到 `local`）会同时撤销该方式已建立的会话；更换外部 OIDC Provider、修改其 issuer 或修改门户域名也会撤销旧的 OIDC/门户会话，且外部用户 `sub` 绑定 Provider ID 与规范化 issuer。HTTPS 下门户 Session/CSRF/外部 OIDC state Cookie 使用 `__Host-` 前缀（`Secure`、`Path=/`、不设 `Domain`），重复同名 Cookie 会失败关闭。授权码有效期很短，兑换前会重新校验访客授权和站点 OIDC 配置，并在 Token 准备完成后再原子消费。详见[统一认证威胁模型](../unified-auth-threat-model.md)。

认证按域拆分，旧 `/account` 页面会自动跳转：

- **平台 → 管理认证**（管理员）：控制台账号、角色；后续的控制台 OIDC 与登录策略也归入此处。
- **平台 → API 密钥**：每个账号自己的 API 凭据。
- **安全资产 → 站点认证**（管理员）：受保护站点使用的身份源与访客账号。
- 站点详情 **安全 → 访问限制 → 登录认证**：当前站点的 OIDC / 站点访客登录方式；原 `?tab=oidc` 链接仍可用。
- 个人资料、密码与 Passkey 仍在右上角 **账户设置**。

站点的 OIDC 登录有自己的 Cookie 密钥。控制台可以自动生成 64 个小写十六进制字符（32 字节，256 bit 熵）；手动填写需为 16–256 个字符且不超过 256 个 UTF-8 字节，不限制字符集（支持 base64 的 `+ / =`、空格/标点及非 ASCII 字符）。保存后界面只显示掩码，无需在本地保存明文。

站点登录方式中的「本地账号」已明确为「站点访客账号」：访客在站点自己的登录页登录，不会进入控制台。
详见英文 [Authentication & API Keys](../user-guide.md#authentication--api-keys)。

## Tunnel（内网服务免入站端口接入）

> 英文原文见 [`docs/user-guide.md`](../user-guide.md#tunnels-internal-services-without-an-inbound-port)。

隧道用于把**内网服务**接入 PingWAF 而不在该主机上开放任何入站端口、也不需要
公网 IP：连接器（`pingwaf-tunnel`）主动向控制面与边缘节点拨号，公网侧由边缘
数据面终止，WAF、限流、挑战、缓存、日志与证书等能力与直连源站完全一致。

**适用场景**

- 源站在 NAT 或无法开放端口的防火墙之后；
- 源站地址只在内网有意义（`10.0.0.5:8080`、`app.internal:8443`）；
- 公网入口希望留在 WAF 上，而不是内网主机。

隧道不是 VPN：它只承载绑定到它的源站池流量。

**三个必须区分开的状态**

| 状态 | 含义 | 来源 |
| --- | --- | --- |
| **已配对** | 凭据已存在，隧道可用 | 连接器兑换配对令牌时写入 |
| **已启用** | 运维的按隧道开关 | `PATCH /tunnels/{id}` 的 `status` |
| **连接器在线** | 当前有连接器持有控制流 | 控制面实时上报 |

「已配对 + 已启用」而连接器离线，是"配置正确但连接器没跑"，不是坏了；反过来不可能
在未配对时显示「连接器在线」。

**操作步骤**

1. **Agents → Tunnels → 创建隧道**：控制台返回一次性配对命令
   （`install.sh --mode tunnel --server-url ... --token ...`），在内网主机执行即可
   安装连接器、配对并注册 `pingwaf-tunnel.service`。令牌只显示一次（默认 30 分钟
   过期）；重新生成会轮换凭据并断开当前连接器。

   不用安装器时，等价的两步：

   ```bash
   sudo pingwaf-tunnel pair \
     --config /etc/pingwaf/tunnel.toml \
     --server-url https://control-plane:9090 \
     --server-ca-cert /etc/pingwaf/tunnel-ca.pem \
     --token <pairing-token>
   sudo pingwaf-tunnel run --config /etc/pingwaf/tunnel.toml
   ```
2. **在边缘开启隧道监听**：`pingwaf.toml` 的 `[agent] tunnel_addr = "0.0.0.0:9443"`
   （或 `--tunnel-addr` / `PINGWAF_TUNNEL_ADDR`），并在 agent 详情里填写
   **隧道入口地址**（连接器拨号的公网 `host:port`）。该面板同时显示监听状态与
   连接器要固定的证书 SHA-256。防火墙只需在边缘放开隧道端口，内网侧无需任何入站。
3. **把源站池绑定到隧道**：站点 → 基础 → 源站池 → 编辑 → **隧道** 选择器。池内的
   节点地址随后由连接器在内网解析。隧道的目标清单由绑定它的源站池推导，无需另配。

**请求如何流转**

```
客户端 ──TLS──► 边缘 :443 ──► WAF 流水线 ──► 绑定隧道的源站池
                                                │
                                     127.0.0.1:<桥接端口>
                                                │
                                       TLS + 多路复用会话
                                                │
                                       连接器（内网）
                                                │
                                       10.0.0.5:8080（源站）
```

桥接就是普通源站，链路里没有特殊分支：WAF 照常判决、缓存照常命中、日志照常记录，
访问日志把源站显示为 `tunnel://<名称>/<目标>`。连接器只拨控制面下发的目标清单
（可被本地 `allowed_targets` 进一步收紧），边缘无法让它访问策略之外的地址。

**验证是否真的通了**（按失败顺序排查）

1. **连接器在线**：**边缘节点 → 隧道** 中该行显示「已配对」+「连接器在线」，详情
   面板的 **边缘节点** 至少有一条；本机可用
   `pingwaf-tunnel status --config /etc/pingwaf/tunnel.toml` 看到同样的实时状态
   （已建立会话的 ingress、生效的目标、最近一次吊销原因）。
2. **边缘提供入口**：同一面板能看到边缘与 **目标**；**边缘节点** 为空说明没有边缘
   开启监听或未填入口地址（见上文第 2 步）。
3. **站点经隧道可达**：以站点自己的 Host 访问：
   ```bash
   curl -sv -H 'Host: app.example.com' https://<边缘地址>/ \
     --resolve app.example.com:443:<边缘地址>
   ```
   返回源站的 `200` 即全链路正常；`502/503` 说明边缘没有会话（回到第 1 步），或
   连接器到不了源站（看连接器日志里的 `target is unreachable`）。

详情面板的 **使用该隧道的站点** 列出绑定该隧道的站点——即禁用/删除它的影响面。

**不出网环境：通过 SOCKS5 代理**

只能经 SOCKS5 代理出网的主机（跳板机、企业网关）同样可以运行连接器：指定代理后
**两条通道**（控制面流与所有边缘会话）都走它，没有分通道开关，也不会静默回退直连
——需要代理的主机直连本来就不通。

```toml
# /etc/pingwaf/tunnel.toml
socks5_proxy    = "10.0.0.1:1080"          # 或 socks5://10.0.0.1:1080
socks5_username = "connector"               # 可选
socks5_password = "…"                       # 可选
```

命令行 / 安装器同样支持：

```bash
pingwaf-tunnel run --config /etc/pingwaf/tunnel.toml \
  --socks5-proxy 10.0.0.1:1080 --socks5-username connector

curl -fsSL …/install.sh | sudo bash -s -- --mode tunnel \
  --server-url https://control-plane:9090 --token <pairing-token> \
  --socks5-proxy 10.0.0.1:1080 --socks5-username connector
```

说明：

- **目标主机名由代理解析**（SOCKS5 ATYP 3）——内网里出问题的往往正是本地 DNS；
  目标为 IP 字面量时按地址发送。
- 凭据可写在 `socks5://user:pass@host:port` 里；显式的
  `--socks5-username`/`--socks5-password`（或配置键）优先；密码建议用
  `PINGWAF_TUNNEL_SOCKS5_PASSWORD` 传入，避免被 `ps` 看到。
- 握手（greeting、可选认证、CONNECT）有独立超时；代理卡住时报错会指明卡在哪一步
  （拒绝所有认证方式 / 用户名密码被拒 / connection refused / 超时），不会让连接器
  永久挂住。
- 代理只用于连接器的**出站**拨号，不改变边缘访问源站的方式。

**连接器命令与配置**

```bash
pingwaf-tunnel pair   --token <pairing-token> --server-url https://cp:9090 [--config PATH]
pingwaf-tunnel run    [--config PATH]
pingwaf-tunnel status [--config PATH]
```

| `tunnel.toml` 键 | 含义 |
| --- | --- |
| `tunnel_id`、`credential` | 由 `pair` 写入 |
| `server_url`、`server_ca_cert`、`server_tls_name` | 控制面及其 TLS 信任 |
| `ingress` | `host:port[=sha256]` 入口；由控制面下发，也可在本地固定 |
| `allowed_targets` | 可选本地白名单，与策略取交集（绝不合并） |
| `socks5_proxy`、`socks5_username`、`socks5_password` | 经 SOCKS5 代理出网 |
| `session_token` | 给边缘的短期令牌，由控制面刷新 |

`status` 不会另开控制面流（那会占掉正在服务流量的连接器的会话位），而是读取 `run`
发布到 `/var/lib/pingwaf/tunnel/status.json` 的状态：已连接的入口、生效的目标、
最近一次吊销原因。

**运维动作**

| 动作 | 效果 |
| --- | --- |
| 重新配对 | 生成新令牌并轮换凭据；运行中的连接器被断开，需用新令牌重新接入 |
| 吊销 | 立即作废凭据；绑定站点在重新配对前返回 503 |
| 禁用 | 保留凭据但拒绝新会话（部署级开关或单隧道开关） |
| 删除 | 删除隧道；仍被源站池引用时返回 `409`，`?force=true` 才会解绑并回退为**直连源站** |
| 设置 | 部署级限制：总开关、配对令牌有效期、单会话连接数、单隧道目标数、会话存活、心跳、会话令牌有效期 |

**排障要点**

- 隧道显示「连接器离线」：连接器连不上控制面，检查 `journalctl -u pingwaf-tunnel`、
  `--server-url` 与 `--server-ca-cert`。
- 连接器在线但「边缘节点 0」：没有边缘提供入口，开启 `tunnel_addr` 并填写入口地址。
- 「目标 无」：还没有源站池绑定该隧道。
- 隧道在线但请求 502/503：该边缘没有会话（监听未开，或证书指纹已变）；agent 详情
  面板可见监听状态与指纹，连接器会在下次配置刷新时取到新指纹。

**本版本的限制**

- 经站点承载 HTTP、HTTPS 与 WebSocket；不暴露裸 TCP。
- 一个隧道即一个信任域：任何服务该隧道所绑定站点的边缘都能请求其任意目标，请按
  网段拆分隧道。
- 单隧道目标数与单会话流数由设置行限制。
- 边缘监听在启动时绑定；入口地址与策略热生效（连通时 ≤5s）。

**安全模型**

- **边缘不会看到连接器凭据。** 连接器出示的是控制面用 Ed25519 签发的**短期
  会话令牌**（签名密钥由部署的 JWT secret 派生）；边缘用规则包下发的公钥校验
  签名、隧道 id 与有效期。凭据本身只用于连接器与**控制面**之间的控制流认证。
- 因此被截获的令牌在有效期内（默认 1 小时，`session_token_ttl_seconds`）之后即
  失效，也无法用于其他隧道。令牌有效期同时决定了**分区边缘**继续接受已吊销隧道
  的上限——若要求更快的吊销收敛，请调小该值。
- 边缘隧道证书本地自签，连接器**固定其 SHA-256**，不匹配即失败关闭。证书会持久化，
  重启后指纹不变。如需轮换：停止边缘、删除其数据目录下的
  `cert.pem` / `key.pem`，再启动即可——新指纹会在下一次心跳到达连接器。
- 边缘只为自身站点引用的目标开流，连接器只拨控制面下发的目标（可被本地
  `allowed_targets` 进一步收紧）。
- 桥接端口仅监听 `127.0.0.1`：边缘主机上的本地进程可以访问，与任何本地代理一致
  ——边缘主机本身是可信的。
- **一个隧道即一个信任域**：任何服务该隧道所绑定站点的边缘，都能向连接器请求该
  隧道目标清单中的任意地址，而不限于自己站点引用的那些。请按网段拆分隧道。
- **吊销在边缘可连通控制面时收敛**：策略（含令牌公钥）会落盘缓存，与控制面分区的
  边缘会继续接受它能校验且未过期的令牌——与本部署对规则本身的 fail-open 行为
  一致。边缘收到下一次规则包后（连通时 ≤5s）吊销即生效。

## Request/Response Rewriting（请求/响应改写）

### Response Body Replacement（响应体替换）

除请求头外，站点还可以重写响应体内的字符串。在站点 **Rewrite Rules** 页配置
（卡片位于规则列表下方），或通过 `PUT /api/v1/sites/{site_id}` 传
`response_replace` 对象——完整字段列表见
[API 参考的 response_replace](../api.md#response-body-replacement-response_replace)：

```json
{
  "path": "^/status",
  "status_codes": [200],
  "rules": [
    { "pattern": "Google", "replacement": "PingWAF", "is_regex": false }
  ]
}
```

| 字段 | 含义 |
|-------|---------|
| `path` | 请求路径须匹配的正则；空 = 所有路径 |
| `status_codes` | 需要改写的状态码；空 = 全部。每项 100–599 |
| `rules` | 至多 20 条替换，按顺序应用 |
| `rules[].pattern` | 文本（1–512 字节），字面量匹配；`is_regex` 时按正则编译（必须能编译） |
| `rules[].replacement` | 替换文本（1–2048 字节）；`is_regex` 时 `$1` / `$name` 引用捕获组 |
| `rules[].is_regex` | 将 `pattern` 按正则而非字面量编译 |

两条硬约束，保存时 `400` 强制：pattern 与 replacement 都**不能包含单引号**，
且两侧都不能为空。清除策略用 `null`——或空的 `rules` 列表，同样视为「无策略」。

**压缩响应的编码支持（Unreleased 扩展）：** 替换功能理解 `gzip` / `x-gzip`、
`deflate`（zlib 封装；raw deflate 回退）以及 **`br`（brotli）** 与 **`zstd`**：
正文解压 → 改写 → 以**同一算法**重压缩，`Content-Encoding` 保留。要点：

- 解压后明文上限 **8 MiB**（防压缩炸弹），超限按原始压缩字节透传；
- 解压失败、重压缩失败或**无任何命中**时输出原始压缩字节——无命中时输出与源
  字节逐位一致，ETag 与完整性摘要保持有效；
- 发生改写的响应：删除 `Content-Length`、改为 chunked、强 `ETag` 弱化为 `W/`、
  删除 `Content-MD5` 与 `Digest`、添加 `Vary: Accept-Encoding`；
- 多值编码（如 `gzip, br`）仍按不支持透传，不做替换。

因此：源站若以 brotli 或 zstd 压缩响应（此前会被整体透传、替换不生效），现在
替换照常工作。
详见：[Response Body Replacement](../user-guide.md#response-body-replacement)。

## 缓存与响应压缩（Cache & response compression）

站点可在控制台 **缓存 → 响应压缩** 开启按站点的响应压缩：客户端支持 gzip、Brotli 或 Zstandard 时，边缘压缩符合条件的响应。开关默认关闭，与缓存规则无关（缓存命中时同样生效）。

- `no-transform`、`206`/`Content-Range` 与 `text/event-stream` 响应不压缩（事件流被压缩器缓冲会延迟推送）。
- 普通响应补 `Vary: Accept-Encoding`，避免共享缓存把未压缩响应复用给接受压缩的客户端。
- 压缩可能放大 BREACH 类侧信道：响应中同时含机密信息和用户可控输入时请保持关闭。
- 配置经 `PUT /sites/{site_id}/cache/settings` 的 `response_compression_enabled` 字段保存。

## 安全相关摘要（Security）

> 本节是中文摘要，完整细节以英文原文为准；逐项加固步骤见
> [SECURITY.md 加固清单](../../SECURITY.md#hardening-checklist)。

### 密钥与加固

- `PINGWAF_JWT_SECRET` 与 `PINGWAF_SECRET_KEY` 都应为 **32 字节随机值**（`openssl rand -hex 32`）。
  前者签名登录 token；后者加密通知渠道口令、AI Provider Key 与备份目标凭据，未设置时这些字段以明文入库（仅 WARN），
  且目前**没有在线轮换**——备份与轮换步骤见 [SECURITY.md](../../SECURITY.md#credentials-and-secrets)。
- 默认管理员口令必须在首次登录时修改；compose 与安装器不提供默认口令（安装器生成随机口令并只打印一次）。
- `.env` 权限 `600`、不入版本库；优先使用 secret manager。详见 [deployment.md](./deployment.md)。

### WAF 自动封禁

在「站点 → 防护 → WAF」设置命中阈值、统计窗口和封禁时长。每个代理节点按站点
和来源 IP 统计拦截，达到阈值后实施临时封禁。封禁期间收到的请求不会延长封禁。
已有站点保留一次命中封禁 600 秒的策略，新站点默认关闭自动封禁。修改策略前请升级
提供该站点服务的代理节点。

### 日志与敏感数据

访问日志的响应状态是客户端收到的 HTTP 状态。记录包含上游地址及状态时，详情会展示
「上游状态」。流量与威胁图表的拦截数按安全事件中的 `block` 统计。源站返回的
403 或 429 可在访问日志的 HTTP 状态筛选中查看。

对于能识别命中规则的 WAF 拦截事件，可在详情中使用「快速加白」。保存前核对关联规则
名称与预填条件。条件命中的请求会跳过所选规则，其余 WAF 检测继续生效。保存后可在站点
的自定义规则列表管理豁免。创建前请升级提供该站点服务的代理节点。

访问日志会**原样**保存请求/响应头（含 `Authorization`、`Cookie`、`Set-Cookie`）与最多 8 KiB 的 body，
默认保留 180 天。请把 PostgreSQL 与 Elasticsearch 视作凭据存储：限制读取、加密备份、按需缩短保留期，
不需要 body 时用 `--max-body-log-size 0` 关闭。详见英文
[Log Management](../user-guide.md#log-management) 与 [Log Retention](../user-guide.md#log-retention)。

### MCP 数据边界

MCP 的 `read` key 只能看到**其属主拥有的站点**；只有「key 带 `write` 且属主是管理员」才是 fleet-wide
（可调用控制面审计日志、防御设置等 admin-only 工具）。`write` key 等同管理员凭据，不要交给不受控的 AI 客户端。
详见英文 [MCP Server](../user-guide.md#mcp-server) 与 [api.md 的 MCP 章节](./api.md)。

### AI 助手数据边界

内置 AI 助手调用与 MCP 相同的工具，会把用户消息与工具结果（站点元数据、访问日志、WAF 事件，管理员还包括
控制面审计条目）发送给 **Settings → AI assistant** 配置的第三方 provider。仅在该数据允许离开部署时启用，
并审阅 provider 的保留与数据处理条款；`allow_write_tools` 默认关闭，非必要不要打开。
详见英文 [AI Assistant](../user-guide.md#ai-assistant)。

### 控制台 OIDC（管理员）

**平台 → 管理认证 → OIDC 接入** 添加仅控制台使用的身份源，与“站点认证”的身份源完全隔离；控制台
Client Secret 不会进入站点配置或 Agent 规则包。在 IdP 注册弹窗显示的回调地址，可先通过
**控制台用户 → 编辑 → 绑定 OIDC 身份** 做显式绑定。

开启“自动创建用户”前必须至少有一条启用的角色映射；仅当映射命中、邮箱已验证且本地无同邮箱账号时
才创建用户，不会按邮箱自动关联。角色映射把 claim（如 `groups`）映射到
`admin`/`auditor`/`viewer`，按优先级取第一条启用规则。ID Token 缺少某个 claim 时该条规则会被跳过；
如果身份源不返回 `groups`，可用 `email` + `eq` 匹配指定邮箱并分配角色。已有同邮箱控制台账号必须显式绑定。

**登录策略** 可分别开关密码、Passkey、OIDC。“仅 OIDC”要求存在本地紧急管理员和已启用的 OIDC
管理员身份；紧急管理员仍可通过登录页的“紧急本地登录”入口使用本地密码；完全锁死时可用 `pingwaf user reset-password --break-glass` 恢复。控制台 OIDC 配置不进入
config snapshot/restore，请使用数据库备份；反向代理后请设置 `PINGWAF_PUBLIC_URL`。

### Passkey（WebAuthn）

Passkey 需要安全上下文：HTTPS 主机名或 `localhost`；`http://` 或裸 IP 不可用，反代后需设
`PINGWAF_PASSKEY_ORIGIN`。丢失设备时用口令登录后在 **Profile** 删除旧 passkey 并重新注册。
详见英文 [Passkeys (WebAuthn)](../user-guide.md#passkeys-webauthn)。

### 安全响应头

控制台与 API 会下发 CSP（`default-src 'self'`、`script-src 'self'`、`frame-ancestors 'none'` 等）、
`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy`；反向代理不得剥离或放宽，
分源部署只应显式放宽 `connect-src`。详见 [api.md → Response security headers](../api.md#response-security-headers)。

### 添加边缘节点与 gRPC 证书

**Agents → 添加节点** 会创建 Agent key 并生成安装命令：

- **控制面地址**：默认由当前控制台主机 + gRPC 端口推导；scheme 跟随 `grpc_tls_mode`（`tls` 为 `https://`，`off` 为 `http://`）。显式填写 `server_url` 时 scheme 必须与实际模式一致，否则返回 `400`，不会静默改写。
- **证书来源**：命令基于 gRPC listener 实际提供的证书，显式 `grpc_tls_cert` / `grpc_tls_key` 优先，否则使用数据库 `control_plane_certificates` 中 `purpose = 'grpc'` 的证书；该证书与控制台 HTTPS 证书相互独立。
  - 自签证书：生成多行安装命令，将信任锚写入 `/tmp/pingwaf-cp-ca.pem` 并传入 `--server-ca-cert`；弹窗也提供下载 CA 证书。
  - 公共证书链：单行命令，不固定叶子证书。
  - 地址不在证书 SAN 中时自动添加 `--server-tls-name`；没有可用 DNS 名称时弹窗给出警告。
- **轮换与故障**：在 **Settings → Control plane HTTPS** 更换证书不会更换 gRPC 证书，也不会使已注册节点失效。单独轮换 gRPC 证书需配置显式 `grpc_tls_cert` / `grpc_tls_key` 并重启，或明确清空数据库中的 `grpc` 证书行后重新生成（现有节点需重新注册或更新 CA）。若已有 active `grpc` 证书但证书/私钥校验失败，启动会报错而不会静默生成新信任根。多副本部署通过数据库共享 `grpc` 证书；使用显式文件时各副本必须配置同一对文件并在轮换后重启全部副本。

详见英文：[Adding an edge node](../user-guide.md#adding-an-edge-node)。

### gRPC 反向代理

Kong 等 L7 网关的 `read_timeout` 会在流式 RPC 一段时间没有响应字节时断开连接（Kong 默认 60s）。
服务端在 `Heartbeat`/`TunnelControl` 上每条客户端心跳后发送 `ServerKeepalive`（`Heartbeat` 空闲时另每 20s 发送），
并启用 HTTP/2 keepalive PING；网关超时应设为服务端 20s keepalive 的至少两倍（120–300s）。
经网关接入时，用 `PINGWAF_GRPC_TRUSTED_PROXIES`（逗号分隔 IP/CIDR，默认空 = 不信任）配置可信代理；
仅当 TCP peer 在列表中时，节点「连接来源」才会从 `X-Forwarded-For`（或 `X-Real-IP`）取真实客户端地址，
且网关必须覆盖该头。该设置只改变显示的来源地址，不改变基于 TCP peer 的权限判定。
