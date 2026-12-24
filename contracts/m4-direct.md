# M4.2 双边受控写入 · yaji-direct-reviewed-write-v1

2026-12-24 契约冻结。依据 [双边只读 v1](m3.5.md) 的身份和静态登记方式新增独立写关系。共享 [业务契约](m4-business.md) 和 [操作表](m4.json)，双边报文以 [m4-direct.json](m4-direct.json) 为准。只部署并蒂莲与雅集。运行时无需 oiam 的仓库、SDK、数据库、服务、环境变量、CA、密钥、网络、事件或网关代理。现有两端尚未开放该 profile。

## 两端登记与隔离

`cloud` 和 `yaji` 为成对的静态登记示例，`local` 是各自的秘密引用和公钥文件引用，仅供管理员核对，不是现版产品可直接加载的配置。通过受信渠道逐项核对除 local 外的登记及公钥指纹，任何不匹配均停用。禁止通过来件、发现地址、用户配置或企业 OP 动态创设写信任。两端全部类别默认关，示例只开 draft，其他类别需双方另行启用。

- `issuer` 是并蒂莲此实例的 HTTPS 签发者，可带路径。按直连 Web 相同的精确 (iss,sub) 解析，sub 为 1–255 个 ASCII 字符的不透明标识，不裁剪、不改大小写、不强转 UUID。`subjects` 是该实例试点名单，示例 methods 的 password 对应并蒂莲 local，另有 ldap、unigate。`provision=allowlisted-member` 允许获准后首建普通成员，也可双方约定 `prebound` 仅匹配预绑定。已存在成员禁止按用户名、邮箱、作者或裸 UUID 自动归并。
- 普通企业 OIDC 仅网页登录。另行启用 oidc 登录方式须管理员登记写委托、本人核验两个来源绑定到同一成员，并蒂莲自身登录可实时撤销。企业 pairwise sub 和本地签发的 sub 不能互猜。签发者仍为并蒂莲，企业 OP 无须提供 login_sid、平台声明或委托接口。无法获知上游停用时延时按本地绝对期限重新认证，治理要求不满足则不开放。
- `client_id` 是写专用机密客户端（示例 lotus-writer），禁止与读、网页、集中或动态 OAuth 重名。`as_issuer` 为目标雅集 HTTPS origin，`token_endpoint` 和 `resource` 分别精确追加 `/oauth/token` 和 `/mcp`。不接受别名、查询、尾斜杠替换、片段、用户信息、重定向或模糊匹配。公开 HTTPS 校验主机及证书链。委托用户私钥只在认证后端，客户端私钥只在网关，雅集分别静态登记公钥集。RS256、RSA ≥2048 位，JWKS 仅 keys，每键仅 kty=RSA、alg=RS256、use=sig、kid、n、e。独立于登录、读、集中和 TLS。双公钥重叠至少至旧签最后签发后 10 分钟且旧证明全部过期。未知 kid 拒绝，泄露立即撤销重登。
- 内网独立双向 TLS 1.3，专用 CA。A 为并蒂莲认证后端，Y 为雅集，G 为网关。A、Y 证书唯一 DNS SAN 各为 source_origin、receiver_origin 的主机，G 唯一 DNS SAN 是 gateway_dns。校验链、有效期、唯一 SAN、双 EKU、服务端主机、Host 和路由角色。禁用代理转授、公开端口及模型、容器访问。G 与 A 同进程可用等价的非公开函数边界，必须从可信运行上下文确定调用者，保留相同字段、权限、原子性和超时，禁止公开本地签名接口。

## 闭合字段

下文加号表示平铺合并无重复键的字段集。除注明外，字段必填、非空字符串。整数、真假值、摘要、首步、业务键、预览、派生、工具和结果按共用业务规范。`profile` 恒为 `yaji-direct-reviewed-write-v1`，`purpose` 恒为 `reviewed_write`。严禁集中 `platform_sid,application_id,mode,delegation_generation,write_generation,write_epoch` 进入直连报文。禁止用 `yaji-direct-read-v1` 的证明、令牌或状态响应。

| 记号 | 完整字段和校验 |
| --- | --- |
| R | `profile,client_id,resource` 逐字匹配静态写登记 |
| I、S | `login_sid,workspace_id,conversation_id,turn_id` 和 `operation,target,revision?`。login_sid 为本次可回查的随机登录引用，至少 128 位且不复用 |
| A1 | `profile,iss,sub,login_sid,subject_version,policy_version`。主体安全版本和本主体对此雅集的准入版本来自并蒂莲权威记录 |
| V | `generation,family_generation,issuer_epoch,decision_expires_at`。全部正整数，分别为本主体和目标的写客户端授权代次、该授权下具体类别代次、来源实例启动代次、决定最晚截止秒 |
| D | A1 + V + `decision_id`。仅限定预览上限 |
| B | R + V + `purpose,scope,interaction_hash,constraints`。按 operation 确定类别，scope 只取该单值，interaction_hash 必须由原 I 重算 |
| U | B + `iss,sub,login_sid,subject_version,policy_version`。从已保存的签发记录按原值重建 |
| L | R + S + `decision_id`，S 始终为原首步，非子步骤 |
| N | 仅 `{active:false,checked_at}`，查无、过期、撤销或原绑定不符。不能携带身份字段 |

所有内部调用为 POST，前缀 `/internal/direct/write/v1/`，见 JSON 的 paths。每次一个 `Content-Type: application/json`、独立 `X-Request-ID`（1–128 位 ASCII 非保留字符），仅签发另带 Idempotency-Key。UTF-8 单对象上限 16 KiB，禁 Cookie、Origin、Authorization、压缩、查询及跳转。成功 200，响应 JSON、Cache-Control: no-store，不设 Cookie。checked_at 为该次核验时间，须在请求开始和接收之间，时钟容差 2 秒，不延长截止。调用超时是含下游的总预算。访问与签发禁自动重试。

| 路径与时限 | 方向 | 请求 → 成功响应 | 幂等、事务和拒绝 |
| --- | --- | --- | --- |
| review-context · 3 秒 | G → A | R + I + S → D | 先查登录、互动和能力，再锁内复核准入、代次、会话，创建独立随机决定和原选择，每次新建。无登录 login_required，无权 access_denied |
| review-status · 2 秒 | Y → A | L → D + active=true、checked_at，或 N | 实时核对原四引用的有效互动、登录和策略，仅证明可读取此目标，不要求已确认，不依赖回调雅集 |
| review-facts · 4 秒 | G → Y | L + kind=preview → member_id、basis。kind=result 另带 idempotency_key、可选 operation_id → member_id、state、条件 receipt | 先 review-status 再本地只读快照，无权 access_denied。无成员时仅获准新私稿预览可回空 member_id。不得搜索、建档或标已读 |
| delegation-capabilities · 1 秒 | A → Y | R + iss、operation、scope → 六字段原样回显 | 每次新建、签发、兑换、使用独立探测。只读当前登记与完整操作能力，不入业务池、不回调。未开 403 forbidden，A 遇非精确成功停止并报 503 |
| review-receipt · 1 秒 | A → Y | R + iss、sub、previous_key、子步 constraints → active=true、checked_at、request_hash=H(请求)，或 N | 仅派生步签发前调用。只读原已提交回执，查原主体、操作链、快照和唯一产物，无回调。否定时拒签 |
| delegations · 3 秒 | G → A | I + B → D + assertion、expires_at | 先独立占申请键，校验能力、父回执与本人决定，最终锁内重验原值、固化步骤及 jti 摘要、签发与审计一并提交。409 拒绝重复，410 过期，403 拒绝无权 |
| access-status · 2 秒 | Y → A | U + assertion_jti、stage → 完整请求 + active=true、checked_at、expires_at，或 N | stage 仅 exchange 或 use。按签发记录逐项复核，expires_at 不超过用户证明、决定、会话。无肯定缓存。依赖异常 503 |
| identity-events · 2 秒 | A → Y | 下节事件 → event_id、seq、result | 按事件 ID 及序号持久去重，提交后回执，冲突 409 |
| reconcile · 2 秒 | Y → A | R + iss、after_seq → 原请求 + head_seq | 只读已提交最大序号并重排缺失原件，水位倒退或历史缺失报 409 |

内部错误仅 `{error,request_id}`。400 invalid_request（格式、未知操作、缺字段），403 forbidden（未登记、角色或静态目标不符）、login_required、access_denied，409 already_used、idempotency_conflict 或 conflict（事件流冲突），410 expired，503 temporarily_unavailable。TLS 失败中止握手。下游错误、响应字段或请求摘要不符、超时、凭据不明一律停止，禁止回退。状态端点遇明确失效回 N，网络故障不可伪造 N。外部兑换、MCP 和原键查账按[共用规范](m4-business.md#兑换调用与核对)。

## 决定、签发和核验

A 在本地核验本人决定，不设网络 decision-status。G 领取确认后不能仅凭卡片 ID 或模型回答获签。A 必须从可信存储独立重建批准快照、四引用、原始身份、设备、目标、步骤和版本，锁内比较原记录。在 issue、exchange、use 都复核互动、撤回、截止、登录、主体、准入、总委托、类别开关和原代次。使用最早截止，登录期限只缩短。重启、丢失互动或换号不能恢复未完成决定。

用户声明为 U + `aud,iat,exp,jti`，客户端仅 `profile,iss,sub,aud,iat,exp,jti,user_jti`。按共用业务规范签验。Y 持久保存授权族及 U、用户 jti、成员、绑定、两证明期限、本站代次和令牌摘要。每次从已验记录生成状态请求，实际调用只能用原步骤参数。G 在网络调用及卡片等待前释放连接，A 的能力和回执查询在事务外，Y 回查 A 时只允许 A 反向请求无业务锁的能力接口。确认、授权和事件通道分配有界容量，超限停写。

## 单跳撤销与恢复

写事件使用独立流，按 (profile,iss,client_id,resource) 从 1 连续编号。事件固定 R + `iss,sub,event_id,seq,occurred_at,type`，event_id 为唯一随机非保留引用，外加下表字段。原读协议及集中事件各走自身端口和队列。两端将共用的实际登录、安全变更和总撤权同时作用于相关读写关系，分别推进各自代次和投递，不接收另一种 profile 的事件。

| type | 附加字段 | 失效范围 |
| --- | --- | --- |
| login.revoked | login_sid | 永久拒绝该登录，保留其他设备 |
| subject.changed | subject_version | 改密、停用、恢复等撤该主体旧版本 |
| policy.changed | policy_version | 撤准入和重授都升版 |
| delegation.changed | generation | 撤销及恢复该主体、写客户端与资源的全部类别。实例总撤权须同步撤读客户端 |
| family.changed | family、family_generation | 只撤该类别旧代次，其他类和读保留 |
| issuer.restarted | issuer_epoch | A 每次启动先推进持久实例代次，按获准主体投递，Y 按实例拒绝旧代次 |

状态变化和原事件同事务持久化。启动先推进代次并安排投递再接受流量。Y 在一个事务内写收件、登录墓碑、各维度最大代次、撤销及连续水位，提交后仅回 applied 或 duplicate。相同事件号和序号同内容幂等，异内容或同序异号 409 隔离。乱序先应用失效，缺口阻断该写流。Y 启动、发现缺口及每 60 秒向 A 对账，after_seq 为连续收件号。重投区间 (after_seq,head_seq]，历史缺失、水位倒退或对账失败持续阻断，禁止手填水位。A 匹配回执后才确认，超时、429、5xx 用原件按 1、2、4 秒指数退避加抖动，封顶 60 秒。永久失败保留原件人工处理。事件只能撤销，不能复活授权。缓存与事件均不能替代实时核验。

Y 停写或重新登记先推进本站持久代次，停兑并废止旧令牌，协调 A 停签升代、作废旧决定、核对在途原键和事件再恢复。新部署不从旧数据库回填肯定状态。只允许新预览、新确认、新证明。

## 离线复跑

在 contracts 目录执行 `python3 test_m4_direct.py` 或 `GOPROXY=off go test -count=1 m4_direct_test.go`。各自只需要该语言标准库、对应测试文件与 JSON。固定时钟的完整报文取 draft.version，首步与后继见 draft.steps，换票占位符替换为实际签名串。state 是合成权威记录，cases 每项从原件重新开始，点路径的数值段为从零开始的数组索引，null 删除成员。before_use 在兑换后才生效，after_final_revoke 表示最终核验后发生撤销。ok 表示该样例允许，inactive 表示状态否定，stop 表示只核对，audit_only 表示已提交但原互动不可交付，其他值取错误码。离线校验不是生产解析器。`make m4-direct` 另覆盖共享业务、SQLite、临时双签和回环 mTLS。
