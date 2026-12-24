# 跨服务身份契约 v1、M3 只读 v2 与 M4 受控写入 v3

[架构与信任边界](../docs/architecture.md) · [实施阶段与回退](../docs/roadmap.md)

[M3.5 双边直连 yaji-direct-read-v1](m3.5.md) · [登记与向量](m3.5.json) · [离线校验](test_m35.py)。独立于下文集中模式，不改变 v1、v2、v3。

M2 覆盖下表的 Web 登录、内部状态接口和两跳失效事件。M3 增加只读委托，[M4](#m4-受控写入-v3) 单独协商受控写入。[可执行的报文示例](m2.json)使用虚构数据，时间仅用于离线检查。

| 阶段 | 调用方 → 接收方 | 接口 | 结果 |
| --- | --- | --- | --- |
| M2 | 雅集 Web → oiam | [OIDC 授权码流程](#网页登录) | 校验平台主体和会话 |
| M2 | 并蒂莲认证后端 → oiam | `POST /internal/v1/login-transactions/confirm` | 确认一次浏览器登录事务 |
| M2 | oiam → 并蒂莲认证后端 | `POST /internal/v1/session-status` | 按登录会话反查实际身份 |
| M2 | oiam → 并蒂莲认证后端 | `POST /internal/v1/subject-status` | 核实主体状态和安全版本 |
| M2 | 雅集后端 → oiam | `POST /internal/v1/access-status` | 按主体或平台会话核实应用准入 |
| M2 起，M4 联合验收 | 并蒂莲认证后端 → oiam → 雅集后端 | 两跳各自 `POST /internal/v1/identity-events` | 登录退出、换号、主体停用、删除、改密和恢复 |
| M3 查询 | 并蒂莲雅集网关 → oiam | `POST /internal/v1/delegations` | 一次性用户委托断言 |
| M4 | 网关、oiam、雅集、并蒂莲认证后端 | 独立 /internal/v3/，见下文 | 按决定和步骤核验 |
| M3 | 并蒂莲雅集网关 → 雅集 OAuth Server | `POST /oauth/token` 新增 RFC 7523 授权类型 | 只签发本实例 MCP 访问令牌 |
| M3 | oiam → 雅集后端 | `POST /internal/v2/delegation-capabilities` | 签发前确认支持只读委托与逐次回查 |
| M3 | 雅集后端 → oiam | `POST /internal/v2/delegation-jwks`、`POST /internal/v2/access-status` | 仅委托公钥、兑换与逐次使用回查 |

## M2 联调约定

| 服务 | 浏览器 HTTPS origin 示例 | 内部 mTLS origin 示例 | 内部证书唯一 URI SAN |
| --- | --- | --- | --- |
| oiam | `https://oiam.localhost:18090` | `https://127.0.0.1:18443` | `spiffe://oiam.local/oiam` |
| 并蒂莲认证后端 | `https://ai-cloud-auth.localhost:18080` | `https://127.0.0.1:18444` | `spiffe://oiam.local/ai-cloud-auth` |
| 雅集 | `https://yaji.localhost:18081` | `https://127.0.0.1:18445` | `spiffe://oiam.local/yaji` |

这些地址可按环境替换，内部 origin 独立配置，均无尾斜杠。端口不能隔离 Cookie，真实浏览器联调请用三个不同的主机名和匹配证书。每个环境和目标实例组合独立签发内部 CA，服务持有自己的 clientAuth + serverAuth 证书和私钥，校验链、有效期、唯一 URI 及目标 DNS/IP SAN。公网证书与内部信任根分离，不信任 CN 或代理头。内部每次只发一个最多 16 KiB 的 JSON 对象，设置 `Content-Type: application/json`、`X-Request-ID`，确认另设 `Idempotency-Key`，两个请求头各用 1–128 位 URL 非保留字符，建议随机 UUID。回查需实时生成 `checked_at`，联调主机时钟差应在 2 秒以内。登录确认保留来源的原始 `auth_time` 和 `checked_at` 进行比较，认证时间不得晚于核实时间。时钟容差不会延长会话有效期。

1. 仅 `application_id=yaji`、`client_id=yaji-web`，按试点 UUID 显式授予准入。静态登记回调为雅集公开 origin 加 `/api/auth/oidc/callback`，逐字匹配。`ai-cloud-yaji` 预留给 M3，不能作为网页登录客户端。
2. oiam 公开 `GET /login?id=…` 检查原 Cookie 后 302 到并蒂莲公开 `GET /auth/oiam?transaction_id=…`。并蒂莲核实同源、CSRF 与当前登录，仅通过同源 `POST /api/v1/auth/oiam/confirm` 取得完成码。拒绝用户指定的跳转目标。
3. 并蒂莲使用 `location.replace` 导航到固定 issuer 加 `/login/resume#transaction_id=…&completion_code=…`，两个值分别 URL 编码。恢复页立即清除片段并用同源 `fetch` 发送表单 `POST /login/resume`（`application/x-www-form-urlencoded`）提交这两个字段。禁止把完成码放进查询串。成功后脚本截获 303，顶层导航到原 `/authorize/callback?id=…`，再 302 到登记回调。浏览器拒绝、事务超时、响应丢失均从雅集重新开始。
4. ID Token 增加正整数 `subject_version`、`policy_version`。支持首次查询省略版本，建议雅集从签名声明取两者做首次比对。每次重授准入使用新策略版本。后续必须按原授权携带版本，任一不符即拒绝。回查先于事件发现升版时，`subject.changed` 中从停用转有效归类为 `reactivated`，持续有效的安全版本变化归类为 `password_changed`，只表示失效范围，实际改密或重置原因以源端审计为准。

## 通用规则

**身份。** 每个环境固定一个 HTTPS `iss`，逐字比较。`sub` 为并蒂莲完成账号解析后的原用户 UUID（小写、带连字符、非零）。绑定操作不换号。同名、邮箱相同、目录 DN 相同都不能触发平台合并。雅集用 `(iss, sub)` 唯一约束和同一开户事务处理 Web 与 MCP 并发首用，默认普通成员，冲突时读回已有行。作者标识、角色、封禁和审批均由雅集维护。

**三种引用。** `login_sid` 指并蒂莲的一次登录，来自后端核实过的会话。`platform_sid` 是 oiam 为该登录关联的不透明平台会话引用，Web 与 MCP 首次接入时按来源和登录会话唯一创建。雅集再维护本域会话。各引用不能单独用于认证。禁止用 OIDC 库的 `sid`、聊天 ID 或 Agent 运行令牌替代。每次新登录必须生成新的高熵 `login_sid`，同一环境内永久不复用。重复确认只能缩短平台会话期限。即使应用准入已撤去或在回查期间变更，对已有精确匹配的登录也须保留权威回查给出的更短期限，继续拒绝失效的授权。退出、过期或撤销后，即使来源返回更晚的到期时间，也必须重新登录并取得新引用。

M1 只保存来源会话引用的摘要。M2 由并蒂莲生成稳定、可回查且不具登录能力的 `login_sid`，在 oiam 持久关联该引用以支持反向核验。不得保存原 JWT、上游 Cookie 或目录令牌。并蒂莲的安全版本映射到 oiam 登录身份的 `SecurityVersion`。跨服务的策略版本和事件记录由迁移 006、007 引入，迁移 008 补充快照入队标记与对账任务修订号。

**内部传输。** 表中 `/internal/v1/` 只在独立监听地址接受 mTLS。双向核验证书链、有效期和配置的服务身份，逐环境、调用方、目标实例、路径和方法授权。并蒂莲认证后端与雅集网关分用证书。禁用跨站重定向、浏览器和 Agent 容器访问。服务身份及实例从受信配置确定，不信任请求头自报的调用方。公开的 OIDC 和 OAuth 端点使用各自协议规定的客户端认证。

**报文。** 内部接口使用 UTF-8 JSON 对象，成功返回 HTTP 200，响应 `Cache-Control: no-store`。下文花括号列出字段，默认必填且为非空字符串，`?` 表示可省略。所有时间为 UTC Unix 秒整数，区间不含到期时刻。版本为正整数，`active` 为布尔值。`subject_version` 为并蒂莲按主体单调递增的安全版本，`policy_version` 为 oiam 的应用准入或委托策略版本。授权记录保存签发时的版本，核验发现版本变化即拒绝旧授权。

**兼容性。** v1 可以增加不影响授权的可选字段，接收方忽略未知扩展。拒绝重复字段、缺失必填项、未知安全枚举和无法执行的约束。新增强制校验、改变字段含义或放宽信任边界须另开版本，先部署接收方，再切换发送方。旧版事件清空或完成对账后才能下线旧接收方。

**错误与重试。** 内部接口使用如 `{"error":"temporarily_unavailable","request_id":"example-request"}` 的错误体。每次调用携带独立的 `X-Request-ID` 用于排查。错误不包含下游响应、栈、凭据或用户资料。未通过 TLS 认证时直接中止握手。OIDC 和 OAuth 使用协议错误格式。

| HTTP | `error` | 调用方处理 |
| --- | --- | --- |
| 400 | `invalid_request` | 校正格式、必填字段或版本 |
| 403 | `forbidden`、`access_denied`、`login_required` | 分别检查服务权限、应用准入或要求重新登录。不能改用其他账号 |
| 409 | `already_used`、`idempotency_conflict` | 一次性响应不可重取。同键异参停止并核对 |
| 410 | `expired` | 放弃过期事务，重新发起 |
| 429、503 | `rate_limited`、`temporarily_unavailable` | 在总预算内遵循 `Retry-After`。超时或状态未知时拒绝跨服务访问 |

v1 联调默认总超时为并蒂莲状态回查 1 秒，应用状态核验、确认、委托申请和单次事件投递各 3 秒，OIDC 或 OAuth 换票 5 秒。总预算包含下游调用，浏览器等待用户操作另计。只读查询遇到瞬时故障可在预算内重试一次。并蒂莲发请求前释放本地数据库事务和连接，为回查保留有界容量。原登录、聊天和文件功能不等待 oiam 或雅集。

确认和委托申请必须带随机、不可复用的 `Idempotency-Key`。按调用方、路径、键保存请求摘要和处理状态，保留至少覆盖事务及其产物的有效期。相同请求只允许一次签发。并发或已完成的重复请求返回 `409 already_used`，不重放凭据。响应丢失时重新发起登录或按当前互动重新核验后申请委托，不重放业务写入。事件另按事件 ID 去重。日志、链路追踪和审计不得保存令牌、断言、一次性码、Cookie、认证头、完整回调 URL 或请求正文。

## 网页登录

1. 雅集 `GET /api/auth/oidc/start` 保存经过校验的站内相对路径和目标版本。创建一次性浏览器事务，服务端保管随机 `state`、`nonce` 和 PKCE verifier。即使当前有雅集 Cookie，从并蒂莲进入也核实当前主体。
2. 雅集以固定 issuer 读取 `/.well-known/openid-configuration`，检查返回的 issuer，使用发现的授权、令牌和 JWKS 地址。顶层跳转携带 `client_id=yaji-web`、`response_type=code`、`scope=openid`、精确登记的 HTTPS `redirect_uri`、`state`、`nonce`、`code_challenge` 和 `code_challenge_method=S256`。仅向该静态机密客户端开放上述范围。首次不要求静默登录。
3. oiam 绑定原授权请求、客户端、PKCE 挑战、短时随机 `transaction_id` 及本域浏览器 Cookie，转至并蒂莲固定同源中转页。中转页用当前并蒂莲登录凭据向本域 `POST /api/v1/auth/oiam/confirm` 提交 `{transaction_id}`。仅接受同源请求。原登录过期或旧 JWT 缺会话时，先由并蒂莲完成现有登录流程。该凭据不交给 oiam。
4. 并蒂莲后端从当前登录解析会话，向 oiam 的 `login-transactions/confirm` 提交 `{transaction_id, login_sid}`，不接受浏览器指定用户、会话或回调。oiam 回查 `session-status`，核实准入并原子确认未过期事务，返回 `{completion_code, expires_at}`。并蒂莲同源接口转回相同结构。一次性完成码仅经当前浏览器送至配置固定的 oiam 恢复页，最长 60 秒且不晚于原事务、登录到期。可通过 URL 片段交接，由恢复页立即清理后同源 POST。中转页禁用缓存、外部脚本和 Referrer。
5. oiam 同时验证原浏览器绑定、原请求、确认结果和完成码，原子消费后恢复授权。仅凭事务号不能取回结果。雅集 `GET /api/auth/oidc/callback` 校验浏览器事务和 `state`，处理 `code` 或协议错误。雅集后端用 `client_secret_basic` 提交表单 `grant_type=authorization_code`、`code`、原 `redirect_uri` 和 `code_verifier`。超时或 `invalid_grant` 时重新开始，禁止重复换码。
6. 校验 `id_token` 签名、允许的算法、`iss`、`aud`、适用时的 `azp`、`iat`、`exp`、原 `nonce`、`sub` 及非空 `platform_sid`。若使用 UserInfo，返回的 `sub` 必须一致。换得的 `access_token` 只用于 oiam 的相应受保护资源，无刷新令牌。再以 `access-status` 实时核实平台会话并保存版本。只在上述检查通过后解析成员，签发本域 Secure、HttpOnly 会话并保留 CSRF 防护。当前雅集账号不一致时先确认切换，取消不展示目标私有数据。

外部 MCP 客户端继续走雅集授权码、PKCE、资源绑定和用户明确同意。雅集保存外层客户端、回调、state、挑战、资源和权限，在 OIDC 返回后恢复同意页。两层事务、授权码及 state 分开验证。用户拒绝时终止。

## 状态回查

以下路径均相对于 `/internal/v1/`。对格式正确且已获服务授权的查询，`active=false` 是确定的拒绝结果。查询不到、已过期、已撤销或主体与会话不匹配均不得放行。无法完成核实时返回 503。所有时间以权威服务核实当时为准。

| 路径 | 请求 | 有效时的响应（`active=true`） |
| --- | --- | --- |
| `session-status` | `{login_sid}` | `{active, login_sid, sub, auth_time, method, expires_at, subject_version, checked_at}` |
| `subject-status` | `{sub}` | `{active, sub, status, subject_version, checked_at}` |
| `access-status` | `{iss, sub, application_id, mode, platform_sid?, subject_version?, policy_version?}` | `{active, iss, sub, application_id, mode, platform_sid?, expires_at?, subject_version, policy_version, checked_at}` |

- 并蒂莲的 `method` 为本次实际登录方式 `local`、`ldap` 或 `unigate`，`auth_time` 为认证时间。`status` 取 `active`、`suspended`、`deleted`。停用与删除返回同一主体响应结构，`active=false`。不存在的主体和无效登录统一返回 `{active:false, checked_at}`。
- oiam 只接受调用方获准的 `application_id`，先核实 issuer、主体、应用和版本。`mode=session` 强制请求和有效响应包含 `platform_sid`，对照本地映射回查并蒂莲登录，核实同一主体，返回各层最早的 `expires_at`。Web 使用此模式。内置 MCP 也必须核实会话，并强制使用下文 v2 委托专用回查。`mode=subject` 只供独立第三方授权的状态检查与对账，禁止提供会话字段，仅回查主体，不能据此建立登录或委托。
- 首次 Web 验证从有效响应取得版本。之后携带已存版本。不一致或拒绝时返回 `{active:false, checked_at}`，不得用此次结果更新旧授权版本。对账按不带旧版本的新查询获取权威状态，不恢复旧授权。
- 登录、授权码或断言兑换、签发、写入、敏感下载及传输票据消费实时核验。除下文强制逐次回查的内置委托外，普通私有读取最多沿用最近一次成功权威核验后 60 秒，且不得超过凭据或会话期限。各层沿用最早的 `checked_at`，命中缓存不续时。收到撤销立即失效。该时限从并蒂莲或 oiam 已知变化时起算，外部目录另需通知或定期核对。

## 撤销与主体变更

`POST /internal/v1/identity-events` 每次一条事件。两跳共用信封 `{event_id, type, occurred_at, iss, sub, subject_version, login_sid?, platform_sid?, status?, reason}`。每跳生成独立唯一 `event_id`，重试保持原 ID 和原报文，`iss` 固定为本环境平台 issuer，生产者由 mTLS 确定。成功响应 `{event_id, result}` 的 `result` 为 `applied`、`duplicate` 或 `stale`。

| 方向和 `type` | 必填内容 | 接收动作 |
| --- | --- | --- |
| 并蒂莲 → oiam，`login.revoked` | `login_sid`，`reason=logout` 或 `switch` | 永久阻止用该次登录重建平台会话，撤销关联授权请求、码和令牌。即使映射尚未建立也记录撤销 |
| oiam → 雅集，`session.revoked` | `platform_sid`，`reason=logout`、`switch` 或 `revoked` | 撤销关联的 Web 会话、内置委托授权族、传输票据和待决定事项，清除缓存。保留其他设备和独立第三方授权 |
| 两跳，`subject.changed` | 新 `subject_version` 和完整 `status`，`reason=suspended`、`deleted`、`password_changed`、`password_reset` 或 `reactivated` | 按新版本作废该主体所有旧请求、会话和授权，含第三方授权与刷新令牌。恢复时仍需新登录和重新授权 |

会话事件不得含另一跳的会话引用或 `status`，主体事件不得含会话引用。仅雅集本域退出时雅集自行清理本站会话。雅集本地封禁、降权及独立撤销始终优先，平台恢复不能覆盖这些决定。

1. 发送方在本地变更事务中登记待投递事件，提交后异步发送。oiam 先落库处理第一跳，同时把已映射的平台会话撤销和主体变更登记到下游待投递表，再确认接收。没有平台会话时无需虚构下游引用。
2. 接收方以来源服务和 `event_id` 唯一去重，落库后才返回 200。相同 ID 不同内容返回 409 并告警。会话撤销只收紧，不能因主体版本已前进跳过。主体版本只增，过旧快照返回 `stale`。同版本状态冲突或版本有缺口时，先阻断访问并持久登记对账工作，再按权威状态回查补齐。已删除 UUID 不复用。
3. 失败或超时采用有上限的指数退避加抖动补投，遵守 `Retry-After`。永久格式或授权错误隔离告警，保留原记录供修正后重投，监测最旧未投递时间。恢复备份和版本回退须核对撤销记录、版本和积压，确认旧授权不复活后再放行。

## 内置 MCP 委托

### 静态登记与版本

[共享正反例](m3.json)使用与 M2 相同的合成身份和时钟。JWT 以头和声明展开，两处同名占位符在运行时替换为对应紧凑签名串。在本仓库运行 `go test ./internal/bridge -run TestM3Examples` 检查报文。反例用 patch 顶层覆盖（null 表示删除）替换同名样例字段，其他字段不变。`inactive` 表示 HTTP 200 的否定状态，对应顶层同名对象。`headers` 用于申请，其余内部请求仅需 `Content-Type` 和独立的 `X-Request-ID`。内部 v2 沿用 v1 的独立监听、mTLS、POST、JSON、请求号、错误格式、不可缓存与预算。M3 新请求对象字段集合封闭，禁止多余、重复、大小写变种和 null。

- 一个环境只登记一个雅集公开 HTTPS origin，固定 issuer、内部三端 origin、独立内部 CA。网关唯一 URI SAN 为 `spiffe://oiam.local/ai-cloud-yaji`，沿用双 EKU，仅可申请委托。认证后端仍为 `ai-cloud-auth`。固定 `application_id=yaji`、`client_id=ai-cloud-yaji`、`purpose=read`、`scope=yaji:read`，按公开 origin 拼接两个精确地址，禁止重定向、别名、查询、片段和尾斜杠。雅集只对该静态机密客户端启用此 grant 与 private_key_jwt，禁止其参与注册、刷新、授权码或同意流程。oiam 只登记网页客户端 `yaji-web`。
- M2 的 v1 状态、事件、OIDC 及第三方明确同意不变。v1 新增原约定的申请，JWT 与申请成功字段不变。新强制语义由 v2 独立承载。每次申请先由 oiam 以自身证书向雅集发送 `POST /internal/v2/delegation-capabilities`，正文 `{iss,client_id,resource,profile}`。仅已配置该 issuer、客户端、公钥信任和资源，并启用本文**全部**兑换、每次核验、隔离及工具限制的雅集可精确回显四字段，`profile=yaji-read-v2`。无用户字段，不递归调用 oiam，禁缓存，1 秒内完成。未启用返回 403，缺失、超时、响应不符或非 200 时 oiam 返回 503 且不签发。并蒂莲状态回查仍用 v1。
- 先部署支持 v2 的 oiam 和雅集接收方，再开启雅集和 oiam 委托，最后切网关。无 v2、未知模式、缺必要字段、无登记或回查失败均拒绝，禁止退到 v1、旧绑定、第三方授权或发起浏览器跳转。不同授权族在雅集持久区分，由可信签发路径决定，不能由请求者选择。回退时先停网关与雅集委托，作废存量内置令牌。旧版不得将其识别为第三方令牌。

### 申请

网关向 oiam 的 `POST /internal/v1/delegations` 提交下列对象。示例使用保留域名和合成引用。

```json
{
  "login_sid": "example-login",
  "workspace_id": "example-workspace",
  "conversation_id": "example-conversation",
  "turn_id": "example-turn",
  "client_id": "ai-cloud-yaji",
  "resource": "https://rp.example.test/mcp",
  "purpose": "read",
  "scope": "yaji:read"
}
```

八个字段均为非空字符串，引用不含 NUL、首尾空白。申请另带 Idempotency-Key，同一调用方、路径及键的首个结构有效请求即占用，按八字段值比较，不比较 JSON 排序和请求号。失败、并发、重启、丢包后也不可重取，保留至少 24 小时。网关从已认证连接与当前互动推导上下文。禁止传任意主体、选择最近活跃会话、接受定时任务或管理员代看。oiam 按服务身份匹配预登记的目标实例、客户端、资源、权限和用途，回查 `session-status`，核实准入并关联平台会话。M3 只接受示例中的只读用途与权限。返回 `{assertion, expires_at, platform_sid, subject_version, policy_version}`。仅后端持有凭据，禁止进入对话、工具参数、浏览器、用户容器或日志。

用户断言是独立委托密钥签名的短期 JWT。受信算法和公钥集按用途独立配置，按 `kid` 轮换，保留有效旧公钥。必需声明如下。

| 声明 | 校验规则 |
| --- | --- |
| `iss`、`sub`、`platform_sid` | 固定平台 issuer、已核实 UUID 和对应平台会话 |
| `aud`、`client_id`、`resource` | 分别精确匹配目标雅集的 HTTPS `/oauth/token` 地址、静态客户端和该实例规范 HTTPS `/mcp` 地址 |
| `iat`、`exp`、`jti` | 断言有效期至多 60 秒且不超过会话余期，每份断言随机唯一标识 |
| `subject_version`、`policy_version`、`scope`、`purpose` | 版本与当前授权一致，权限采用空格分隔的 OAuth 字符串，用途与操作一致 |

两套 JWT 均只接受 RS256（RSA 至少 2048 位），受保护头仅有 `alg=RS256`、`typ=JWT`、非空 `kid`，拒绝自带密钥或地址。按用途、issuer 和 kid 唯一选键，禁止混用网关、委托、OIDC 与 TLS 密钥。aud 只收单字符串。iat 不晚于当前时间加 2 秒，`iat < exp <= iat + 60`，到期无宽限，两种证明的 jti 各自独立，至少 128 位随机性，编码后为 22–128 位 URL 非保留字符。拒绝重复声明、缺必填或不支持的约束。两套 JWKS 只含 RSA 公钥（kty、kid、alg、use=sig、n、e）。

- 雅集凭自身证书向 oiam `POST /internal/v2/delegation-jwks` 提交 `{}`，返回 `{"keys":[…]}`。与 OIDC JWKS 分开。验签时从固定内部地址读取，未知 kid 可刷新一次，仍未知或不可用则拒绝。oiam 轮换保留旧公钥 10 分钟。若包含全部有效公钥的响应将超过 16 KiB，拒绝本次轮换，保留当前签名和所有仍有效的旧公钥。
- 网关私钥只在网关后端。通过可信部署渠道向雅集静态登记独立公钥 JWKS 文件，先装新旧公钥并重载，再切网关签名 kid，最后一次老键签发至少 10 分钟后移除老公钥。禁止动态从 JWT 获取公钥。

M4 才接受 `purpose=reviewed_write`。申请和断言同时增加 `constraints` 对象 `{decision_id, operation, target, snapshot, idempotency_key, revision?}`，涉及任务时必须提供整数修订号。网关与雅集逐项验证，限制实际工具、参数、私有或公开范围和业务审批。目标或快照变化后重新确认。无法表达约束时拒绝签发。写令牌不进入通用缓存，结果未知时按原业务幂等键或 `operationId` 核对。

### 兑换

并蒂莲网关向目标雅集 `POST /oauth/token` 发送 `application/x-www-form-urlencoded` 表单。仅静态登记且获准该模式的机密客户端可调用。动态注册保持独立授权流程。

| 字段 | 值 |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| `assertion` | oiam 的用户委托断言 |
| `client_id`、`resource`、`scope` | 与断言和客户端登记逐项匹配，不接受省略后扩大默认权限 |
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | 网关独立私钥签名的 `private_key_jwt`。其 `iss=sub=client_id`，`aud` 为同一令牌端点，要求 `iat`、`exp`、独立 `jti`，有效期至多 60 秒 |

雅集分别核验两套证明，按用途、签发者、`jti` 原子去重，至少保留到接受窗口结束。实时回查 v2 委托状态和雅集本地状态，在事务中解析成员并签发仅用于该实例 `/mcp` 的不透明令牌。首次无需雅集 Web 会话。失败按 OAuth 返回 `invalid_client`、`invalid_grant`、`invalid_scope` 或 `invalid_target`。禁止重放断言。

成功返回 `{access_token, token_type, expires_in, scope, resource, member_id}`，`token_type=Bearer`，`expires_in` 为正整数秒，最长 300 秒且不超过登录或平台会话剩余时间，不签发刷新令牌。网关核对实例、`tools/list` 和 `yaji_whoami.user.id` 与 `member_id`，不一致立即停止。只读令牌缓存按主体、平台会话、实例、客户端、权限、用途和版本隔离。网关和雅集同时限制工具发现、实际调用与参数，排除标已读、初始化等副作用。单独撤销委托后持续拒绝新签发，直到显式恢复。

### 委托回查与撤销 v2

雅集使用雅集内部证书向 oiam `POST /internal/v2/access-status` 发送 `{iss,sub,application_id,mode,platform_sid,subject_version,policy_version,client_id,resource,purpose,scope,assertion_jti,stage}`。全部必填，`platform_sid` 在 v2 为 oiam 签发的小写带连字符非零 UUID，`mode=delegation`。仅兑换时取 `stage=exchange`，使用令牌时取 `stage=use`。`assertion_jti` 为用户断言 jti。回查接口按 1–128 位 URL 非保留字符解析引用，无签发记录即返回无效，不能替代兑换时的 JWT 校验。雅集在内置令牌记录上保存这些绑定值，使用时从记录取值，禁止接受调用方覆写。成功有效响应回显全部字段，另含 `active=true,checked_at,expires_at`，expires_at 是最早会话到期时间。拒绝响应沿用 `{active:false,checked_at}`。静态授权不符返回 403，格式错误 400，核验不可用 503。任何不匹配均拒绝。

- oiam 逐次核实签发记录、委托开关、应用准入、两个原版本、平台与来源登录。兑换还要求原断言未过期，使用阶段不延长令牌，最迟到断言到期后 300 秒。雅集负责验签、双 jti 原子消费和令牌实际有效期。每次 MCP 请求都实时核验，禁用正向状态缓存，收到会话或主体事件照 M2 处理。网关如复用令牌也不得跳过雅集核验。
- 已准入主体在静态委托开启时默认允许。按 issuer、主体和登记的雅集资源单独撤销该固定客户端的 read 委托，覆盖该主体所有设备和互动。持久拒绝新签发，既有断言不得兑换，存量令牌不得再用。撤销和恢复均审计，不推进应用 policy_version，不撤销 Web 会话和独立第三方授权，不发送 M2 会话撤销事件。移除再授准入、重新登录或重启不清除委托禁用。仅显式恢复后新签发的断言可用，恢复不解除其他禁用。

### MCP 只读集合

网关和雅集同时执行白名单，雅集在令牌认证后强制限制发现和调用，不依赖 profile、工具描述或 `yaji:read` 标签。网关不传 `X-Yaji-Profile`，内置令牌固定返回下列两项，任何 profile 均不能扩权。保留 MCP `initialize`、`notifications/initialized`、`ping`、`tools/list` 和 `tools/call`。工具 arguments 必须是对象，拒绝多余、重复、null 或错误类型字段。

| 唯一允许的工具 | 参数与效果 |
| --- | --- |
| `yaji_whoami` | `{}`，仅取本人身份，核对返回 object.user.id 和兑换的 member_id |
| `yaji_list_my_works` | `{}` 或仅可选整数 `limit`（1–100，默认 50）、上页 nextCursor 原值 `cursor`（1–1024 个字符，匹配 `^[A-Za-z0-9_-]+$`）。仅查本人可见作品，空结果为 `object.items=[]`，失败不得冒充空列表 |

首次兑换允许按 (iss, sub) 原子建普通成员。除此之外禁止业务初始化、标已读（包括带 read scope 的 `yaji_mark_notification_read`）、首次读取会初始化标签的 `yaji_list_issue_labels`、写入、审批、下载票据及所有未列工具。不得用用户名、作者 ID、模型参数或聊天历史切换身份。

## M2 接入前提

- 并蒂莲先发布兼容版，增量增加可撤销登录、主体版本与持久事件，保留现有用户、凭据、绑定、业务外键、存储前缀及工作区。旧 JWT 在原有效期内只继续访问原服务。新 JWT 增加会话标识、签发时间和版本，覆盖长连接及重新连接。前端退出或换号先通知后端撤销，再清理本地状态。
- 雅集使用隔离新实例和空库。按明确指定的平台主体配置管理员。联测密码、LDAP、UniGate 绑定与换号、同名不同主体、停用后恢复、事件延迟和跨服务停机。M3 再验证 Web 和 MCP 并发首用。
- 并蒂莲兼容版与集成版必须识别相同迁移头。保留增量数据与未投递记录，演练兼容版、集成版、回退兼容版和再次升级。停用集成后，原登录、聊天、文件和绑定继续工作，已撤销凭据持续失效。

## M4 受控写入 v3

[共享报文、操作表和反例](m4.json) · [Python 摘要校验](test_m4.py) · [oiam 接入](../docs/m4.md)。在 oiam 运行 `python3 contracts/test_m4.py`。示例为合成数据，时间为固定测试时钟。负例沿用 M3 顶层覆盖规则，`flows.<示例名>.<操作点号后的部分>` 选取步骤。supported 表示本版可实现的精确组合，只有实时协商成功才能用。original 表示保留现有独立入口，denied 表示此委托明确拒绝。两者都不能申请 v3。未列操作一律拒绝。试点互动一旦选择委托，任何拒绝、未知、超时均停止，严禁借旧 OAuth、其他主体或更宽 scope 重做。

| 混跑组合 | 结果 |
| --- | --- |
| 任意一端只有 M2 | 原 Web 和第三方同意，不能委托 |
| 全部有 M3，任一端缺 v3 或具体步骤 | 只走原 v1 申请、v2 状态的两工具查询。v3 缺路径、字段、能力或状态即关闭该写入 |
| 全部支持对应 v3 且主体与类别均放行 | 新路径预览，确认后逐步签发、兑换与回查。M3 仍原样执行 |

沿用 M3 证书、固定登记、两套 CA、独立签名密钥、16 KiB 上限、时间及超时预算。v1 申请已经封闭，不能扩展后指望旧端执行约束。v3 只在独立 mTLS 监听提供下表 POST，路径前缀 /internal/v3/。每次独立 X-Request-ID，严格 JSON 对象，字段逐层封闭，禁重复、大小写变体、null、空标识、错误类型、代理身份、Cookie、认证头、跳转与缓存。不得向模型、浏览器、工具参数、容器、日志或追踪交付任何证明或委托凭据。业务参数只由可信后端组装。

| 路径 | 发起 → 接收 | 必须执行 |
| --- | --- | --- |
| delegation-capabilities | oiam → 雅集 | 每次建上下文、签发、兑换及使用时，按操作精确回显 m4.json 六字段。仅支持该操作完整校验和必要前后步骤才可回显，禁递归。停用返回 403，oiam 对不可用或不符返回 503 |
| review-context | ai-cloud-yaji → oiam | 从当前本人互动取得四引用，加 client_id、resource 和首步选择 operation、target、revision?。回查 v1 session-status，锁定准入、总委托和分类策略，复用 platform_sid。返回身份、版本、三代次、随机 decision_id 与最晚决定时间（最多 300 秒，受会话限制）。只记录预览上下文，无断言、授权或雅集业务写入 |
| review-facts | ai-cloud-yaji → 雅集 | **新增专用内部入口**，仅此证书，仅 kind=preview 或 result，传原首步选择与 decision_id。result 另带原步骤 idempotency_key，可附 operation_id。先回查下一行，按返回的 (iss,sub) 核对本人成员及雅集实时权限。返回 member_id 与受限 basis 或结果。无 Web、旧绑定、MCP 通用读权限要求。不初始化成员或业务数据，尚无成员时仅新建私稿可返回空 member_id，兑换才原子开户 |
| review-status | 雅集 → oiam | 原首步选择与 decision_id 必须命中同一上下文。实时核实来源登录、准入、版本、代次、期限，成功返回 review-context 响应加 active、checked_at。只供上述受限读取，不能据此写入 |
| delegations | ai-cloud-yaji → oiam | 原四引用、固定目标、purpose=reviewed_write、单一 scope、原三代次与期限、完整 constraints。带独立 Idempotency-Key，沿用 M3 占用、24 小时、并发与丢包语义。成功字段见样例。签发前必须通过下两行适用的检查 |
| decision-status | oiam → ai-cloud-auth | 在 issue、exchange、use 三阶段逐次核实。完整正文见样例，stage 取当前阶段。只接受认证后端以其独立证书返回的实时正向确认 |
| review-receipt | oiam → 雅集 | 仅派生子步骤，签发前核实前序步骤已经提交，按原主体、实例、previous_key、decision_id、前序快照和 operationId 查询不可变回执，核对唯一产物与子步骤目标。不得触发回查环或执行写入 |
| access-status | 雅集 → oiam | 每次兑换、每次 MCP 请求及变更提交前，以已验用户声明或持久令牌记录生成请求。v2 字段加原三代次、期限、constraints，mode=delegation。成功完整回显，expires_at 不晚于原证明、会话与决定。禁止用 v1/v2 或预览状态替代 |

**决定权。** 并蒂莲认证后端在可信存储中将上下文、原主体及登录、工作区、对话、互动、目标、原始预览、精确参数、每步派生规则和期限固定在一起。网关校验本人仍在当前互动，禁止代看、定时任务或模型代点。展示实际内容、范围、副作用和审批提示，经本人显式确认（同源、CSRF 和并发版本检查）才原子标记已核准。任何变化、取消、过期、退出或互动结束使决定失效，不延长、不转移到新上下文。每次 decision-status 从权威记录比对请求全部值、复核当前互动和实际资料，确认该步仍可执行，不能把收到的摘要直接回签。雅集独立重建参数和实时事实，比较摘要及当前任务，核验权限、封禁和审批。oiam 不加载文件或裁决角色，只检查身份、策略、结构、顺序、权威响应及持久绑定。

**摘要和类型。** H(x) 为无 BOM 的 UTF-8 紧凑 JSON 的 SHA-256 小写十六进制。键限 ASCII，递归按键排序，数组保序，字符串按原 Unicode 标量保留（无 Unicode 或换行转换），仅转义引号、反斜线和 U+0000–001F，采用 JSON 短转义优先、其余小写十六进制。整数在安全范围内，无浮点、指数、负零、null 或重复键。对应 Python 的 json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(',',':')) 和 Go jsontext.Value.Canonicalize 的该子集。时间用 UTC Unix 秒，版本、代次和 revision 均为正整数。引用和对象 ID 见 types，四引用须使用不透明 ID，不能包含真实路径。带前缀的 ID 须有非空后缀。decision_id 为 22–128 位随机 URL 安全标识。所有操作的 target 和 snapshot 都是对象，表中字段必填，问号仅表示条件字段。无隐式参数，constants 中的默认值必须显式物化。正文、附件、路径、审阅卡片都不能进入 JWT。

- interaction_hash = H([login_sid,workspace_id,conversation_id,turn_id])。两种权威核准（decision-status 与 review-receipt）成功只返回 {active:true,checked_at,request_hash:H(请求对象)}，须命中本次完整请求。失败为 {active:false,checked_at}。时间须是本次调用内的核实时间，容差 2 秒，不延长任何期限。异常、非 200、字段或摘要不符返回 503。明确否定签发返回 403 access_denied，状态查询返回 200 inactive。建上下文时无效来源登录返回 403 login_required，已有上下文的会话失效后申请返回 403 access_denied，结构或未知操作 400 invalid_request，静态目标或证书不符 403 forbidden，过期决定签发 410 expired。重复申请 409 already_used，变参 409 idempotency_conflict。
- constraints 固定为 {decision_id,operation,target,snapshot,idempotency_key,revision?}。snapshot.basis=H(预览事实)，payload=H(以下规定的有效载荷)，两步共享同一快照。业务键为字符串 m4- 拼接 H([decision_id,operation])。它与申请头和两个独立 jti 各自不同。一个决定只允许首步和表定的唯一后继，原步骤再次申请只能同参同业务键。请求丢包不能取回凭据，先查结果，不能用新业务键重做。

### 操作表的读法

每行的 `target`、`snapshot`、`arguments` 和 `receipt` 列出对象字段名。前三者只允许列出的字段，回执另有必填 `operationId`。`revision=true` 表示约束顶层必须有同一个正整数修订，false 时必须省略。`action` 是业务动作，只有 `arguments` 包含同名字段时才发送它。start 传 `goal`，直接工具由工具名确定动作。各行的 `scope` 是完整的单值，不拼接 read。`operation_id?` 仅派生自本决定 start 的 advance 必填。既有任务的 advance 禁止包含它。

| 字段 | 类型及约束 |
| --- | --- |
| `target` 中的 ID | `types.id` 字符串，按 `types.prefixes` 检查 ID 种类。MCP 的 workId、versionId、versionContextId、issueId、topicId、taskId 分别取绑定 ID，不做别名、标签、最新版本或大小写替换 |
| `target.intent`、`snapshot` 各值 | `types.digest` 字符串。`expectedSnapshot` 来自雅集，大小写和原值保持不变。`version_digest` 和版本回执 `digest` 则使用带 `sha256:` 前缀的版本摘要 |
| `title`、`body`、`content`、`path` | Unicode 字符串。标题和正文在预览之前去首尾 ASCII 空格、制表符、CR、LF，按 Unicode 标量计长，之后不再修剪。文件文本与文件名不改写。仅允许单个非隐藏、无斜杠、反斜杠或控制字符的 Markdown 包内文件名，禁止用户目录路径 |
| `files`、`license`、`creation`、`workCard` | files 为单元素数组，元素固定为 {path,encoding,content}。其余三个为对象，分别取 constants.licenses 之一、空对象及精确 {workId,versionId}。allowFork 和 publish 为 JSON 布尔值 false |
| 结果 | 编号 number 和 revision 为正整数。任务 status 为 active、waiting、completed 或 cancelled，waiting 时必须有 approval_id。未提交或未知状态不返回伪造回执。雅集按当前本人和可见性裁剪结果 |

### 三类完整流程

1. **私稿**。flows.draft 从当前工作区读取本人选定的单一 Markdown，重新读取并逐字节比对，先预览后保存。title 去首尾空白后 1–80 字，kind=doc、allowFork=false。intent=H({title,kind,allowFork})，首步无 work_id，basis 固定为 {intent,visibility:"private"}。payload 输入是 {work,version}，分别为去业务键的创建参数和去 workId 与业务键的版本参数。只收一个安全相对文件名、utf8、至多 128 KiB，显式 v1.0.0、publish=false、空 creation 和表定许可之一。雅集核对首步 intent，按已保存的创建参数和实际版本重算整体 payload。仅在本人私有、标题和类型不变、无版本且原创建回执精确匹配时，使用其 work_id、operation_id 和原 intent 申请 draft.version。成功须仅一个 ready、未发版版本，核对本人、许可、文件清单与摘要。不能追加、发版或公开。技能、复用与附件保留原路径。
2. **社区**。flows.comment 的 issue_id 由固定作品和版本下的可见讨论取得。basis 为 target 加 version_digest 和 thread_revision（雅集对当前讨论 ID、所属版本、可见性、锁定、更新时间、内容和回复修订的权威摘要，讨论尚不存在时取作品讨论设置修订的摘要）。payload 为去业务键的完整实际参数。body 去首尾空白后 1–4000 字，issue 另有 2–120 字的 title，versionContextId 取固定版本。comment 只收 issueId、body 和键，必须复核所属作品、版本和实际可见性。topic 固定 workCard={workId,versionId}，reply 只指定 topicId 和正文及键。二者只允许公开，提示参与者通知。issue 与 comment 明示 internal 或 public，公开必须提示。只返回对应讨论、反馈或回复 ID、编号和操作回执。复测、证据、派生、修复和自动结单不在本流程。
3. **私有发版与整件转公开**。按 flows.publish → 独立 flows.finish → 另一次 flows.share 依次确认。每个 goal 分开，禁止沿 nextAction 自动推进。仅单固定版本、当前私有、无冲突且雅集 yaji_preview_action 允许时，按样例投影 basis，包含精确 action、digest、work_revision、范围、当前和条件结果、审批要求和替换对象，缺默认版本或替换审批用空字符串。展示默认版、公开版本集合、问题范围和替换审批影响。publish 只允许 ready → 私有 published，share 只允许已发版且条件公开集合恰为该版。expectedSnapshot 是雅集原始 64 位十六进制 snapshot，原样进入 snapshot、payload 和 advance 参数。start 只登记同 goal 任务，不能向此工具传 expectedSnapshot，雅集仍要在锁内核对影响。payload 按样例合并 start 参数与 action、expectedSnapshot。凭已核实回执绑定唯一 task_id、operation_id、revision=1，再复核任务与影响后仅允许对应 advance。已有任务直接预览 advance，禁止 operation_id，在 basis 与 payload 中均追加 taskId、revision。finish/cancel 独立确认，basis 及 payload 按 flows.finish，不能携带 expectedSnapshot。所有已有任务的 revision 必须与调用相同，提交后核实 +1 及步骤记录。等待审批只报告 waiting 与 approval_id，不宣称已公开，审批及后续状态始终归雅集。

**受限复核。** review-facts 只按首步精确目标取上述事实，禁止任意搜索、列表、初始化和标已读。result 仅按该本人、客户端、资源、原目标、原操作链与已存业务键查一笔，附 operation_id 时必须同笔。只回 committed 加表中 receipt 和 operationId（任务可含 approval_id），或 pending、unknown、failed，不返回正文和传输地址。雅集在同一事务持久化幂等记录、绑定、业务结果和回执，重放也需当前可见性。未知先按原键或对应 operationId 对账，绝不换键或自动重做。只有明确未提交且决定仍有效才可同键同参继续。上下文失效后可在重新核实的同主体同目标预览上下文中只读查原回执，不能继承旧决定；停写时冻结自动流程，用雅集受控审计对账。

### 兑换、逐次使用和关闭

沿用 M3 独立 RS256 双证明、JWKS、精确 aud 和表单，两个声明集都强制 profile=yaji-reviewed-write-v3，客户端证明还须带user_jti（值必须等于雅集验签通过的用户证明 jti），两个 jti 不同且各自去重。两份证明均最多 60 秒，客户端证明不晚于用户证明。原子消费并实时回查后，仅签发绑定该成员、原证明及完整约束的独立不透明令牌，最多 60 秒且不晚于两证明、决定及会话，无刷新、不缓存。错误沿用 OAuth 分类。网关核对 member_id、resource、scope、期限及精确工具集。仅允许 M3 的协议握手方法及本步单一工具的发现、调用，拒绝 profile 扩权、额外参数及 _meta 覆盖。yaji:publish 与 yaji:feedback 只是必要条件。雅集在事务内锁定目标、复算预览、检查实际参数和幂等，提交前最后一次 use 通过才执行。不得以普通 OAuth 路由、Web 或 read 状态替代。

应用准入版本、主体安全版本、总委托 delegation_generation、分类 write_generation、服务启动 write_epoch 及决定期限分别锁定，不得以新值刷新旧决定。分类停写只影响对应类别，总撤销覆盖所有内置授权。关停先停止新互动、持久撤销、雅集作废授权族，再停服务。本地撤销先于 oiam 最终锁内检查提交则拒绝。并蒂莲决定撤回以最后一次权威回查为界。已通过最终核验的在途事务仍可能提交，雅集本地撤销和业务锁继续生效。无跨库原子回滚，已提交结果保留并按原键对账，严禁为补偿擅自删除或发布。
