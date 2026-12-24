# M4.1 集中受控写入 · yaji-reviewed-write-v3

2026-12-24 冻结。与 [m4.json](m4.json)、[共用业务契约](m4-business.md)、[集中登记与证书](../docs/m3.md#证书和密钥) 一起使用。v1、v2 和双边读没有写权限。M3 仍只允许本人身份与本人作品列表。

## 登记和封闭字段

唯一 URI SAN 前缀 `spiffe://oiam.local/`。表中 G 为并蒂莲网关 `ai-cloud-yaji`，A 为并蒂莲认证后端 `ai-cloud-auth`，O 为 `oiam`，Y 为雅集 `yaji`。每个实例组合按环境使用独立内部 CA，与公开 CA 分离。TLS ≥1.2，核验链、时效、双 EKU、唯一 URI SAN 和目标 DNS/IP SAN，按实际证书和路由鉴权。G → Y 的私网权限仅 review-facts。禁止信任代理身份头、浏览器、用户容器和自报主体。

八项均为独立监听的 `POST /internal/v3/<路径>`，仅接收一个 ≤16 KiB 的 UTF-8 JSON 对象。禁止未知、重复、大小写替代、null、空标识、错误类型、查询、路径改写、重定向、Origin、Cookie、Authorization 和压缩。单一 Content-Type application/json，可带 charset=utf-8。每次单一 X-Request-ID，1–128 个 ASCII 非保留字符。仅 delegations 另带独立 Idempotency-Key。200 成功，所有响应 JSON、单一 Cache-Control: no-store，无 Set-Cookie。时间、约束和幂等按共用规范。下文加号表示字段平铺，未标可选则必填。具体类型与 [Go 定义](../internal/v3/types.go) 及 JSON 同名样例一致。

| 记号 | 字段及来源 |
| --- | --- |
| I、S | 共用四引用及首步 `operation,target,revision?`。禁止把 draft.version 或带 operation_id 的 advance 当首步 |
| R | `client_id=ai-cloud-yaji,resource=登记的雅集公开 origin + /mcp` |
| T | R + `purpose=reviewed_write,scope`（按操作表的单值） |
| A1 | `iss,sub,platform_sid,subject_version,policy_version`。固定 oiam HTTPS origin，后两项为来源安全版本、应用准入版本。sub 与 platform_sid 为小写非零连字符 UUID |
| V | `delegation_generation,write_generation,write_epoch,decision_expires_at`。分别为主体和资源的总委托、对应类别、issuer 启动代次、决定最晚截止 |
| D、B | D = A1 + V + decision_id。B = V + `constraints` |
| L | `decision_id` + S，始终传原首步，包括查子步结果 |
| N、P | N 仅 `{active:false,checked_at}`。P 仅 `{active:true,checked_at,request_hash:H(本次完整请求)}`。checked_at 为 Unix 秒，须处于本次调用起止之间，容差 2 秒，不延长任何有效期 |

## 接口与事务

| 路径、方向和总时限 | 请求 → 成功响应 | 幂等、事务与特有错误 |
| --- | --- | --- |
| review-context · G → O · 3 秒 | I + R + S → D | 先回查 A 的 v1 session-status、检查 Y 能力，再锁内核验准入、总委托、分类、启动代次并复用或新建会话，保存四引用和决定号摘要、原选择及版本。每次新建独立决定，无写许可。登录无效 login_required，未放行 access_denied |
| review-status · Y → O · 3 秒 | L → D + active=true、checked_at 或 N | 匹配原首步，实时核实登录、准入、策略、代次与期限，事务复核。可重复，只用于目标事实或查账，不要求已确认，不调用 Y 或 decision-status |
| decision-status · O → A · 1 秒 | A1 + T + B + stage、interaction_hash → P 或 N | stage 仅 issue、exchange、use。A 依授权记录和原互动逐项重建并核对全部值，实时复核文件、撤回、会话和本次步骤。只读，不消费，也不能原样回签未验证的请求。N 拒签或使状态无效 |
| delegation-capabilities · O → Y · 1 秒 | R + iss、profile、operation、scope → 精确六字段回显 | 建上下文、签发、兑换、使用每次调用。Y 只查本地登记与完整操作能力，不用业务锁、不回调。未开返回 403 forbidden。O 遇非精确成功返回 503 |
| review-facts · G → Y · 4 秒 | L + kind=preview → member_id、basis。kind=result 加原步骤 idempotency_key、可选 operation_id → member_id、state、条件 receipt | 先 review-status 再本地只读快照，按本人及原目标查一笔。获准首建私稿预览可回空成员，不建档。无权 access_denied，详见共用结果协议 |
| review-receipt · O → Y · 1 秒 | R + iss、sub、previous_key、子步 constraints → P 或 N | 仅派生步签发前调用。只读前序真实提交，验证相同主体、目标、原决定、业务键、快照、operationId 和唯一产物，禁止回调。N 拒签 |
| delegations · G → O · 3 秒 | I + T + B → V + assertion、expires_at、platform_sid、subject_version、policy_version | 单独提交申请键占位。能力、父回执、决定、来源回查后，锁内重验，签名与步骤、签发绑定、审计同事务，提交后返回。409 重复或变参，410 过期，403 失权 |
| access-status · Y → O · 3 秒 | A1 + T + B + `application_id=yaji,mode=delegation,assertion_jti,stage` → 完整请求 + active=true、checked_at、expires_at 或 N | stage 仅 exchange 或 use，assertion_jti 为原用户 jti。按 v3 签发路径与 jti 摘要定位，先查本地，再回查能力、决定和来源，锁内再核。可重复，不消费证明。未签、撤销、过期或绑定变化均 N |

每项遵守总时限，包含下游调用。`POST /internal/v1/session-status` 取 `{login_sid}`，沿用 v1 在 1 秒内瞬时故障最多重试一次。其余上述请求禁自动重试。状态不可用、错误类型、字段不符、过时或缺少 no-store 均停止。O 在远端调用前释放数据库连接，回查后用同一事务重验。签发保存点回滚不能撤掉已观察到的更短会话期限。四引用由 G 核实和 A 复核，O 仅校验格式并固定摘要，不能凭 O 的预览响应推断聊天本人已经确认。

内部错误仅 `{error,request_id}`。TLS 认证失败直接中止。400 invalid_request 用于结构、类型、路径编码、未知操作或键错误，403 forbidden 用于调用角色、静态客户端、应用、资源、用途或范围不符。403 login_required、access_denied 分别为需重新登录和明确拒绝。409 already_used、idempotency_conflict 分别为同键同参及变参。410 expired 为签发决定到期。依赖、网络或数据库不明 503 temporarily_unavailable。下游非 200 或错误回显由 O 转 503。无效状态 N 为 200，不能当成可重试错误。请求号无效时 O 另生安全请求号。

## 双证明和实时撤销

用户 JWT 仅 A1 + T + B + `profile,aud,iat,exp,jti`。客户端 JWT 仅 `profile,iss,sub,aud,iat,exp,jti,user_jti`，两者均取 `yaji-reviewed-write-v3`。用户证明用集中专属委托密钥，Y 用自身证书向 O `POST /internal/v2/delegation-jwks` 提交 `{}`，未知 kid 可刷新一次。客户端证明仅信 G 的静态独立公钥。与集中 M3 共用相应角色的密钥，按 profile、路径、绑定和凭据族隔离。不得用 OIDC、公网发现或双边密钥替换。[共用兑换和执行](m4-business.md#兑换调用与核对)规定了 `/oauth/token`、`/mcp`、结果核对和在途请求。Y 持久保存原声明、用户 jti、令牌摘要及本地约束，提交前再次 use。O 的 expires_at 取决定、用户证明和会话的最早期限，Y 另限客户端证明及本站期限。

来源退出和安全事件沿用 v1 两跳。总委托撤销覆盖内置读写，分类只影响该族，均靠实时回查生效，不伪造退出事件。重授准入、恢复和启动均不能更新旧决定。O 每次启动推进同一 issuer 的 write_epoch，含关闭委托的启动。管理员命令不推进。A 若丢失互动或确认记录必须拒绝。Y 重启保留消费、回执与失效记录，重新登记前阻断旧授权。任何端失联不得切换至旧凭据、其他用户、双边或个人 OAuth。

## 向量

`python3 contracts/test_m4.py` 和 `make m4`。JSON 的 `headers` 用于签发，`use` 是 access-status 请求，`result` 是 review-facts 的结果分支。`negative` 的 patch 在目标对象顶层覆盖，null 表示删除。`flows.<流程名>.<步骤后缀>` 选取步骤，basis 取该流程事实投影。`m3.*` 引用未改动的 m3.json。时间为固定示例秒，不能把向量当作实际凭据或演示账号。
