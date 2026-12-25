# m5-read-1 · 冻结协议

[模型和撤销范围](../../docs/m5.md) · [两端登记](registrations.json) · [完整报文](vectors.json) · [参考程序](peers.md)

## 共用边界

固定 HTTPS origin，小写规范主机，省略默认端口，无路径、尾斜线、查询、通配或用户信息。resource 为资源公开 origin 加 /mcp。所有 POST 路径精确匹配，禁止重定向、代理身份、Content-Encoding、查询、Cookie、Origin 和额外认证。内部独立 mTLS，TLS ≥1.2，双 EKU，唯一 URI SAN，校验证书链、期限和目的 DNS/IP。集中独立环境 CA，签发者 O 用 spiffe://oiam.local/oiam，来源 S 为 spiffe://oiam.local/ai-cloud-auth，G 和 R 分别为 spiffe://oiam.local/m5/client/{client_id} 和 spiffe://oiam.local/m5/resource/{instance_id}。双边另用双方独立 CA 和 spiffe://direct.local/authority、spiffe://direct.local/resource/{instance_id}，本地认证后端兼 S、签发者，G 与之同进程。双边不需要集中配置、库或网络。内部 origin 仅从管理员登记取。

一个 UTF-8 JSON 对象，Content-Type: application/json，响应加 Cache-Control: no-store。请求与响应 ≤16384 字节，MCP 响应 ≤1 MiB。所有字段闭合、必填，不接收 null、重复键、浮点、错大小写或错误类型。正整数 1..9007199254740991，仅水位可零。时间为 Unix 秒，允许快钟 2 秒，不给到期宽限。内部每请求一个 X-Request-ID，签发和 contexts 另有独立随机 Idempotency-Key，其他接口不带。引用为 ASCII [a-zA-Z0-9._~-]{1,128}，随机引用至少 128 位熵且长 22..128。client_id、service_id、instance_id、profile 匹配 [a-z][a-z0-9.-]{0,62}，scope 匹配 [a-z][a-z0-9.:-]{0,62}。sub 集中为非零小写 UUID，双边为 1..255 可见 ASCII，不做归一。相同术语均逐字比较。

## 内部 POST /internal/m5/

以下加号为字段平铺。T = {version:"m5-read-1",mode:"central" 或 "direct",iss,client_id,instance_id,resource,profile,scope}。iss 为签发者 HTTPS origin。I = {interaction_id}，由可信网关每次本人操作产生随机引用，关联本人、设备、原登录、连接、工作区及会话轮次（如适用），一次限一个目标和能力。H = {context_code}，随机一次性秘密。U = T + {sub,jti,iat,exp,aud}，aud 为资源公开 origin 加 /oauth/token。Q = {version,mode,iss,instance_id,resource}。权威保存 U 与实际会话、审批过的策略代次关联，不外传原始登录。

| 后缀和方向 | 全部请求 → HTTP 200 响应 | 总预算 |
| --- | --- | --- |
| contexts · S → O | T + I + {login_sid} → H + {expires_at} | 3s |
| delegations · G → O | T + I + H → {assertion,expires_at,jti} | 3s |
| capabilities · 签发者 → R | T → 原样 T，只读当前完整支持的本地登记 | 1s |
| jwks · R → 签发者 | Q → {keys:[JWK,...]} | 2s |
| access-status · R → 签发者 | {stage:"exchange" 或 "use",claims:U} → {active:true,checked_at,expires_at,stage,claims:U} 或仅 {active:false,checked_at} | 3s |
| events · 签发者 → R | Q + {seq,event_id,type:"grant.revoked",jti} → {event_id,seq,result:"applied" 或 "duplicate"} | 2s |
| reconcile · R → 签发者 | Q + {after_seq} → 原请求加 head_seq | 2s |

1. 集中 S 从已核实的当前登录取 login_sid，必须展示并核对实际登记和活跃本人互动。A 后端内部交接，B 使用本人在 S 的同源确认页输入互动号再转交一次性码。S 页接收的只有目标选择和互动号，映射到固定登记，禁止从浏览器接收 login_sid、sub。O 只认 S 证书，按 [v1 session-status](../README.md) 实时回查，绑定不可重建的来源摘要、平台会话、T、I、主体、准入及授权版本。码只存摘要，最多 60 秒且不超登录。G 的证书须匹配 client_id，O 核实 T、I 和 H 后原子消费，后续失败也不能复用。双边前两步是进程内操作，直接核实本人和互动，禁止公开代签接口。
2. contexts、delegations 按 (签发者,调用证书身份,路径,申请键摘要) 独立持久占位，结构有效后先提交，即使拒绝或丢包也保留至少 24h。按解码字段判等，同参 409 already_used，变参 409 idempotency_conflict。授权失败不退码，重新互动使用新键。未知结果不自动重发。
3. 签发前实时检查来源和能力，核对全部 T 才可签发。兑换和每次 MCP 都必须实时核验 U、登记、当前登录和策略，按原值比较完整肯定响应，checked_at 在本次请求开始减 2 至当前加 2 之间。expires_at 取登录截止与 U.exp 较早者。回查后锁内复核全部绑定、撤销与时间，不跨出站持库锁。G 外呼和交付前验证互动尚有效，断线、换号、自动化、代看均拒绝。双边本地权威亦核验原互动。拒绝未登记能力、陈旧响应、失效、未知必需约束和自动降级。
4. 内部错误只回 {error,request_id}。400 invalid_request 格式或路径，403 forbidden 证书角色、登记或目标错误，403 access_denied 无准入或策略，403 login_required 登录无效，410 expired 交接失效，409 如上或事件冲突，503 temporarily_unavailable 依赖、超时或不可信回包。TLS 失败直接断开。状态接口对已认证目标的未知、过期、撤销或不匹配记录只回 inactive。只可重试只读查询及原事件。
5. 状态变化和未过期签发的撤销同事务提交，每笔失效签发生成一条事件。Q 内 seq 从 1 连续，event_id 为随机引用或 UUID，重试原件。资源以 Q 内 seq 和 event_id 分别唯一，按 jti 永久拒绝旧凭据，事件可早于兑换。先持久化再回执，重复同内容幂等，冲突 409 并隔离，缺口拒绝该流并提交最后连续水位对账。启动、发现缺口和定期对账。签发方返回已提交头并重排之后原件，水位倒退或历史缺失 409 idempotency_conflict。分实例独立退避，保留事件和水位。重授仅放新签发。

## 双证明和短票

只收 RS256 紧凑 JWS，头仅 {alg:"RS256",typ:"JWT",kid}，kid 为引用。用户证明载荷 U，客户端证明仅 {version,mode,iss,sub,aud,iat,exp,jti,user_jti}，iss=sub=client_id，user_jti=U.jti，aud、version、mode 同 U。两个 jti 独立随机引用。iat ≤ now+2，iat < exp ≤ iat+60，now < exp，客户端不晚于用户，用户不晚于登录。按精确登记、用途和 kid 选唯一键。JWK 仅 kty=RSA、alg=RS256、use=sig、kid、n、e，≥2048 位。R 每次换票按 Q 取委托公钥；客户端公钥按目标静态分发。禁止从 JWT 选 URL。用户、客户端、Web、内外 TLS、不同实例和模式分键。先发布后切签，旧验证键至少保留 10 分钟且覆盖全部旧票。泄露先停发、撤销再换。证书轮换保持角色，换角色另登记。

公开 HTTPS POST /oauth/token，5s，application/x-www-form-urlencoded，精确七字段无重复，grant_type、client_assertion_type 常量见向量。assertion、client_assertion 为以上证明，client_id、resource、scope 同 T。R 核对目标和权限，按 Q、用途、签发者和 jti 原子持久消费双证明，后续失败不退。实时 exchange 后复核当地成员绑定与权限。仅回 {access_token,token_type:"Bearer",expires_in,member_id,resource,scope}，不透明随机引用令牌只存摘要，member_id 为本站引用。expires_in 正整数 ≤60，取两证明和回查剩余最短值。无刷新、跨轮缓存或跨目标转交。HTTP 400 {error} 取 invalid_request、invalid_target、invalid_scope、invalid_client（含客户端重放）、invalid_grant（用户证明或绑定），503 temporarily_unavailable。先验客户端再验用户，同对重放为 invalid_client。

## MCP 和业务适配

公开 HTTPS POST /mcp，5s，Authorization: Bearer 短票，MCP-Protocol-Version: 2025-06-18，Accept: application/json, text/event-stream。本版无状态 JSON-RPC 2.0 单对象，响应 application/json。请求仅 jsonrpc、method、id（正整数，通知省略）、params。initialize 带 protocolVersion、capabilities:{}、clientInfo:{name,version}，返回同版本、capabilities:{tools:{}} 和 serverInfo:{name,version}。notifications/initialized 带 {}，回 202 空。ping、tools/list 带 {}，分别回 {} 和 {tools:[{name,description,inputSchema},...]}，schema 为闭合 JSON Schema object。每次均回查 use。只显示和执行下表的精确工具集合，tools/call 仅 {name,arguments}。禁止 _meta、批量及任何写副作用。

| profile / scope | 唯一允许的工具、参数及 object |
| --- | --- |
| yaji-read-1 / yaji:read | yaji_whoami {} → {user:{id}}；yaji_list_my_works {} → {items:[{id,title},...]}，本人首 50 件，沿用雅集可见性 |
| knowledge-read-1 / knowledge:list | knowledge_whoami {} → {user:{id}}；knowledge_list {} → {items:[{id,title},...]} |
| knowledge-read-1 / knowledge:search | knowledge_whoami 同上；knowledge_search {query} → 同列表，query 为首尾无空白的 1..80 个 Unicode 标量，无控制字符，按标题或正文 casefold 子串匹配 |

知识库先按当前成员过滤，再按文档 id 升序取前 50。所有 id 为引用，title 为非空文本。先核对发现集合、whoami 的 user.id 与兑换的 member_id，再查询。成功仅回 {jsonrpc:"2.0",id,result:{content:[],isError:false,structuredContent:{status:"succeeded",object}}}。空列表只能来自真实成功。HTTP 401 invalid_token、403 access_denied、413 invalid_request、503 temporarily_unavailable，参数错误用 JSON-RPC -32602。不得向模型输出内部凭据或任意响应字段。

审计按事件号、请求号、模式、签发者、主体和登录的受保护关联、client、实例、能力、代次、jti 摘要、结果及时间对账，禁记令牌、原登录、交接码、密钥、正文及参数。只读故障无业务提交。写入继续完整使用 [M4 业务规则](../m4-business.md) 和集中 v3、双边写 v1，包括决定、精确目标和参数、快照、修订、父回执和独立审批。未知提交只按原决定和原键取 result，pending/unknown 停止，failed 且决定有效方可同键同参继续，committed 核对原回执，禁止换模式重做。
