# M4 两端接入与联合验收清单

2026-12-24 · [本轮交接和摘要](m4.md) · [业务](../contracts/m4-business.md) · [集中](../contracts/m4-central.md) · [双边](../contracts/m4-direct.md)

雅集的 Go 路径省略 backend/ 或 backend/internal/，并蒂莲的 Python 路径省略 backend/app/。基于并蒂莲 6892cbea 和雅集 1762732c 的只读核对。两端现有 OAuth 业务工具可作为实现依据。下列内容记录冻结阶段的接入要求。后续两端已接入，复跑版本和实际覆盖范围见[联合报告](verification/m4-joint-20261224/README.md)。

## 给雅集

1. **先做接收和迁移。** 核对 `backend/migrations/0041_delegation.sql` 的 purpose=read、scope=yaji:read 和 `0042_identity.sql` 的客户端、profile 与会话条件。保留 0043 的身份切换和撤销历史。新增写授权持久记录、双证明消费、业务键与回执关联、失效水位和登记代次，按来源和绑定隔离。覆盖角色变化、解绑、封禁和退役触发器，保持原读约束。更新恢复脚本和兼容迁移检查，先验证停写保读。
2. **先回查再启用。** 集中由 `backend/internal/platform` 承接 v3 review-status、access-status 和 v2 委托 JWKS。只对 oiam 开放能力和父回执，仅对网关开放事实。双边按独立写登记、三角色 DNS SAN、静态双 JWKS 和独立事件水位接入。配置表见 [双边 JSON](../contracts/m4-direct.json) 的 yaji。只有整条业务链可核验才回显能力，尤其 draft.create 必须具备 draft.version 及结果查询。能力路径避免占用写事务连接。
3. **拆分授权族。** 在 `internal/oauth/delegation.go`、`internal/auth/delegation.go` 的对应写分支验证精确表单、双签、profile、完整绑定、原子消费和单步令牌。集中与双边写各查自己的权威，禁把读授权提权。`internal/mcp/delegation.go` 和 `internal/api/mcp_delegation.go` 仍只读两工具，`api/mcp_backend.go` 目前拒绝通用 delegated 执行，须有独立的受控分派。`mcp/handler.go` 原读预读上限 16 KiB，新增写专用 1 MiB 上限（文件仍为 128 KiB），原始 JSON 先验再解码，拒绝 _meta 覆盖、批量或任意工具。
4. **受限事实和并发。** 按本人、动作、精确目标和原决定只读查预览或原键结果。`api/idempotency.go` 的事务锁和 `api/mcp_backend.go` 的 user、mcp:工具、key、参数哈希不包含全部写授权语义。另存身份绑定、模式、决定、原首步、操作、完整约束摘要和原始成功回执。业务动作、操作、步骤、审批和回执必须同事务提交。查重和读取历史结果也要复核当前身份、权限及目标。通用 `yaji_get_operation` 需要 read，不能让写令牌调用。HTTP 200、旧操作存在或缺少记录均不足以证明提交。
5. **投影结果。** 从雅集原 `structuredContent.operationId` 与 `object` 取下表来源，提交前对照实际数据库记录，写分支只回共用协议的 member_id、state 和最小 receipt。原工具的 nextSteps、全文、传输票据、全量历史与审批载荷不能转发。按操作生成新的 op_，不能复用前序操作号。
6. **逐类开放。** 先做私稿两步，核对唯一首版、文件清单和无发布。社区按 `api/mcp_p2_tools.go`、`mcp_topics_tools.go` 及 `internal/issues`、`internal/topics` 核对版本上下文、卡片和发言权。任务按 `api/agent_tasks.go` 核验 revision、goal、nextAction、agent_steps。通用 share 任务可能先提示 publish，委托必须拒绝。按 `api/action_preview.go` 在 start 锁内验证快照，在 advance 强制原值。`api/works_handlers.go` 实际替换该作品的待审批，`api/approvals.go` 禁本人审批且会核实 releaseSnapshot。另补问题影响清单与审批消费时的复核，不能只信原预览的 issuesVisibility。

| 原业务对象 | 受控回执取值 |
| --- | --- |
| 创建作品、版本 | object.id → work_id，object.version 的 workId、id、digest → work_id、version_id、digest |
| 反馈、评论 | object.issue 的 id、number，object.comment 的 issueId、id |
| 话题、回复 | object.topic.id，object.reply 的 topicId、id |
| 发版或公开任务 | object.taskId、revision，推进另取 status，waiting 另取 approvalId，并比对步骤中的 operationId、action 和修订 |

## 给并蒂莲

1. **角色和配置。** 保留 `YAJI_MCP_MODE=delegated_read`、`direct_read` 原语义及个人 OAuth。新增独立写开关、模式、主体、类别和目标登记。集中模式网关（G）持平台网关证书与客户端密钥，认证后端（A）提供 `/internal/v3/decision-status` 并保留 v1 session-status。双边按 cloud 示例配独立签名和证书，A 自行创建上下文、签发并实时核验，G 只签客户端证明。`backend/app/direct/grant.py` 当前将两次只读签名放在一个流程，`direct/state.py` 和 045 只有现行登记和 read 绑定。写记录、分类代次、启动代次和独立事件历史需增量持久化，不能覆盖原读客户端或依赖集中配置。另做数据保留和同头回退验证。
2. **互动与本人确认。** 沿用 `services/chat_websocket_handler.py` 的 ChatInteraction 和 `services/chat_decisions.py` 的 check_interaction，核实运行进程、容器、连接、真实登录、工作区、会话、轮次及会话安全版本。`routers/agent_assets.py` 的现有确认路由使用 UUID 参数，`services/yaji_decisions.py` 用 claim_decision 领取后会移除内存帧。保持本地 UUID，后端一对一保存外部不透明 decision_id 和原登录。确认时不能只比 current_user.id。卡片过期取原本地限制和签发截止的较早值，确认后保留可逐次核验、撤回且不会复活的记录。签发、兑换、使用与交付都要判断当前状态，禁复用重连前的决定。
3. **网关。** 参考 `services/yaji_delegation.py` 的外呼前后检查与投影。`services/yaji_gateway.py` 的通用 OAuth 客户端、工具发现和 finish_task 不得自动接管。敏感操作全在可信后端，释放连接再请求。先 review-context、review-facts，展示权威内容，明确本人一次确认后才按映射申请。只面向固定雅集兑换，核对成员、有效期、资源、单值范围、精确工具和成功回执。禁止模型组装最终参数或决定审批。结果送回原互动前再核实，失效只留受保护的对账记录。
4. **四类业务。** 复用 `services/yaji_drafts.py` 的防符号链接读取、单文件复读与许可检查。替换旧 bd-work、bd-version 业务键，禁止用写令牌调用 get_work、get_version 或 recipe。`yaji_community.py` 四种发言严格固定正文、作品、版本与实际讨论。`yaji_deliveries.py` 的卡片修订与雅集正整数 revision 分开保存，原样保留 expectedSnapshot。私稿、私有发版、整件公开、finish、cancel 分别预览确认，禁止接管其他入口的审批或依据 nextAction 自动执行。
5. **恢复。** 先持久化模式、当前成员、原首步、约束及每步业务键，再发送。双击、断线、授权丢失、工具超时、登录改变、停机分别处理。未知只查原键，收据号可辅助但不能换键。已提交的第一步要复用原产物，缺证据或决定过期停止自动续办。处理撤权时先停发、阻止新调用、推进版本和作废授权，再核对在途结果。恢复只允许新决定。

## 混跑与切换

| 环境或变化 | 实际允许的路径 |
| --- | --- |
| 任一产品独立运行，或只有网页/企业 OIDC | 本地业务、各自登录和单独选择的 OAuth。企业 OP 无需任何平台声明。没有写登记和经核验的成员映射则拒绝受信写 |
| M2 或仅一方升级 | 保留已协商能力。M2 本身不提供内置读写 |
| 全链 M3 或 M3.5，缺写 profile、操作、版本、登记、回执或权威状态 | 已开通的原读仍限两个工具。对应写关闭，不能静默转个人 OAuth |
| M4.1 全链具备该操作 | 仅集中三方签发与 v3 核验。oiam 宕机停止依赖它的请求，独立本地业务继续 |
| M4.2 双方具备该操作 | 双边实时签发、单跳撤销，无平台进程或材料。读和写分别登记，可分别停用 |
| 集中与双边在不同关系并存 | 以实际来源、绑定、客户端、资源和模式分开存储及路由。一次互动锁定一条写路径，决不能跨路径使用凭据、决定或回执 |
| 切来源、回退或只停一类 | 冻结旧入口和签发，按原模式查在途，撤销相应授权，排空事件并保存去重和墓碑。核实新 (iss,sub) 与原成员，必要时本人绑定或审计迁移。先接收、再签发、最后网关，逐类复开。不得先关旧回查再处理在途 |

## 后续联合验收入口规划

已实现 `make m4-joint MODE=central` 和 `make m4-joint MODE=direct`。默认 `MODE=all` 连续执行四组。每组从私稿开始，私有发版后才有本轮问题所用固定版，公开后再测试话题。详见[联合报告与剩余条件](verification/m4-joint-20261224/README.md)。下方为完整检查计划，实际覆盖以报告为准。

- 预检三个源码版本、迁移文件与数据库实际头、冻结摘要和部署开关，独立临时项目、回环端口、短期密钥、合成账号、专用对象存储。集中三库，双边仅两个产品库，禁注入任何平台配置、密钥、证书或地址并核对出站访问。真实后端、WebSocket、确认 UI、网关、签发方、雅集和对象存储都要接入，单独记录目录或模型替身。
- 空 Web 会话、无旧 OAuth、首次聊天请求保存单个周报为私稿。先证明预览、拒绝、超时无业务行，再确认两步各一次，唯一 ready、未公开。覆盖 16 KiB 以上、128 KiB 边界及超限、改名、同路径换内容、附件和符号链接。Web 先用、MCP 先用、并发首用成员一致。
- 四种社区发言各跑正反例。跨作品、换版、错讨论、锁定、隐藏、公开范围或正文改变即拒绝。验证话题与回复通知差异。私有发版核对原任务、步骤、增量修订和匿名不可见。整件公开分别覆盖自动、待审批、替换、拒批、过期、版本及相关问题变化、独立审批后重新确认 finish，拒绝代审批和跨 goal。
- 在 issue、exchange、每次 use、最终核验前后断网或撤权，覆盖撤回、断线、换号、改密、退出、代看、自动化、总撤权、分类撤权、重授和重启。最小连接池下回查无环，已通过最后检查的在途结果按原键核对。并发双击、双证明重放、请求或响应丢失、提交未知、伪造前序回执、错误操作号都不得产生第二份业务效果。
- 核实单跳和两跳停机补投、乱序冲突、缺口与对账水位、禁用恢复、切源和兼容回退。留存脱敏版本、摘要、测试数量、失败项、实际成员和业务行计数、审批及审计结果、撤销耗时、未测项和复跑命令。仅释放本轮资源。
