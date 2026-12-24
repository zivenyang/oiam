# M4 共用业务契约

2026-12-24 冻结。适用于 [集中 v3](README.md#m4-受控写入-v3) 和 [双边写 v1](m4-direct.md)。两端可随发行版离线保存本规范和 [m4.json](m4.json) 的 `types`、`constants`、`operations`、`flows`。其余集中报文不能用于直连。示例按独立场景构造，ID、时间与雅集产生的摘要均为合成值。运行时从现场事实重新计算。任何扩大操作集合或改变强制字段语义的版本需重新协商。

## 从本人互动到提交

1. 认证后端锁定实际用户、本次设备登录、工作区、对话、聊天连接、进程和活跃轮次。网关从后端取 `I = {login_sid,workspace_id,conversation_id,turn_id}`，只使用 `[A-Za-z0-9_-]{1,128}` 的不透明引用，必要时保留无歧义映射。`interaction_hash = H([login_sid,workspace_id,conversation_id,turn_id])`。拒绝自动化、代看、模型点击、断开或已结束的互动、其他设备。网页确认请求须验证同源、防 CSRF、当前 HTTP 登录与原聊天登录相等、互动仍在、一次性卡片版本与期限。
2. 仅用 `S = {operation,target,revision?}` 的首步建立上下文。`decision_id` 由签发方生成，至少 128 位随机，编码为 22–128 个 ASCII 非保留字符（字母、数字、`._~-`）。最晚到期取签发方当前秒加 300 与登录截止的较早者。卡片和本地授权可再缩短。预览只读取本次目标，等待用户时不占连接。确认前展示实际内容、目标、许可、范围、副作用、审批及原登录身份，重新读取并比对文件和目标事实。
3. 认证后端在同一事务领取本地卡片并将原主体、登录、互动、模式、资源、决定号、期限、版本、目标、快照、原始参数及允许的后继规则固化。只允许一次从待确认变为已确认。否决、撤回、超时、换号、断线、内容或目标变化后永久失效，不能把决定移到新一轮。核验失败不延长。签发、兑换、每次使用和结果交付都复核本次互动。并蒂莲验证原文件与决定，雅集验证成员、业务对象和实际写入。任何一方无法核实即停。
4. 网关每步独立申请签发、兑换、发现、调用。认证后端逐次判断此步是否来自已确认记录。仅允许下表的单步或规定的两步，子步骤在**同一决定**中从已核实的不可变提交回执补齐服务端生成的 ID。签发方须已有父步签发记录、相同快照和正确 `previous_key`，再取雅集 `review-receipt` 肯定答复。并蒂莲须从可信结果绑定后继，禁止从用户、模型或下一步参数学习新 ID。雅集执行时也核实父回执与当前前置条件。
5. 网关保管两份证明与访问令牌。浏览器仅持本地一次性确认标识，模型、用户容器、工具参数及日志不得接触证明、令牌或后台引用。审计保留模式、服务、事件与请求号、授权版本、受保护的主体/决定/业务键摘要、动作、状态、延迟和操作索引。拒绝记录正文、文件名、参数、SQL 绑定值、JWT、Cookie、传输地址或原始会话标识。

## 编码和绑定

`H(x)` 为 UTF-8 无 BOM 紧凑 JSON 的 SHA-256 小写十六进制。键只含 ASCII，逐层按键排序，数组保序，无 Unicode、文件换行或数字转换。字符串只转义双引号、反斜线、U+0000–001F，短转义优先，其余小写十六进制。Python 可用 `json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'))`，Go 可用 `jsontext.Value.Canonicalize`。先在原字节上拒绝重复键、非法 UTF-8、空值 null、大小写替代、未知或缺字段、浮点、指数、负零、越界整数。版本、修订、代次、编号、Unix 秒均为 1 至 9007199254740991 的 JSON 整数。拒绝布尔冒充整数。仅对账水位允许零。

- `constraints = {decision_id,operation,target,snapshot,idempotency_key,revision?}`。字段闭合。`target`、`snapshot`、`arguments` 的精确字段取操作表，必填，`?` 表示下文限定的条件项。`revision=true` 时约束顶层、实际任务和调用含同一正整数，否则省略。对象 ID 见 `types.id` 和 `types.prefixes`，前缀后必须非空。固定 ID 禁用“最新”、别名和标签替代。
- `snapshot = {basis:H(事实投影),payload:H(有效载荷),expectedSnapshot?}`。摘要、intent 和 expectedSnapshot 是 64 位小写十六进制。版本 digest 是 `sha256:` 加 64 位小写十六进制。原始 expectedSnapshot 仅由雅集计算，不能拿 basis 代替。两步共享完整 snapshot，快照不是执行许可。下列投影的完整样例在 `flows`，所有默认值须在哈希前显式物化。
- 业务键 `"m4-" + H([decision_id,operation])` 进入约束和 `arguments.idempotency_key`。每次**签发申请**另用随机 `Idempotency-Key`，1–128 位 ASCII 非保留字符，禁止等于业务键。与两个证明 jti、跟踪请求号分开生成。签发方按实例、调用身份、版本化路径和申请键摘要独立提交占位，至少 24 小时。结构有效后即占用，拒绝或丢包也不退。相同解码字段再次申请返回 409 already_used，同键变参 409 idempotency_conflict。不能取回旧 JWT。仅确定没有业务提交、决定仍有效时可用新申请键重新签同一步的原约束。
- 标题和社区正文在展示前去首尾空格、制表符、CR、LF。若仍有会被雅集 `strings.TrimSpace` 去掉的边界字符，拒绝并重审。长度按 Unicode 标量。文件名和内容不得修剪或改写。

## 四类开放顺序

| 步骤 | 唯一 MCP 工具 | 成功回执除 `operationId` 外的全部字段 |
| --- | --- | --- |
| draft.create | yaji_create_work | work_id |
| draft.version | yaji_create_version | work_id、version_id、digest |
| community.issue | yaji_create_issue | issue_id、number |
| community.comment | yaji_comment_issue | issue_id、comment_id |
| community.topic | yaji_create_topic | topic_id |
| community.reply | yaji_reply_to_topic | topic_id、reply_id |
| publish.start、share.start | yaji_start_task | task_id、revision，必须为 1 |
| publish.advance、share.advance | yaji_advance_task | task_id、revision、status，waiting 时还须 approval_id |
| publish.finish、share.finish、publish.cancel、share.cancel | yaji_advance_task | task_id、revision、status |

社区只给 `yaji:feedback`，其余只给 `yaji:publish`。不能拼接 read，也不能由 scope 推导其他操作。`supported` 只代表协议定义，能力协商逐步启用。`original` 留给用户另行选择的独立入口，`denied` 及未列动作拒绝。禁止直接发布、改可见性、代审批、上传、下载票据、初始化标签、标已读和 repair。技能、附件、复用、派生、证据、复测、修复、结单、交付列表、说明及恢复不纳入委托。

### 1. draft

从本人当前工作区逐层禁止符号链接和路径遍历，只读取本人选择的单个常规 Markdown 文件。包内只传非隐藏文件名，后缀 .md（大小写不敏感），禁目录、斜杠、反斜杠和控制字符。UTF-8 内容至多 128 KiB。先展示全文和许可，确认及敏感外呼前按同一文件引用复读，比对字节。`work={title,kind:"doc",allowFork:false}`，title 1–80 字。`version={semver:"v1.0.0",publish:false,files:[{path,encoding:"utf8",content}],license,creation:{}}`，许可只取 `constants.licenses` 之一。

首步 `intent=H(work)`，target 仅 intent，`basis={intent,visibility:"private"}`，`payload={work,version}`。雅集用实际 work 重算 intent，保留创建参数及整体快照。子步从原回执固定 work_id、operation_id，沿用 intent，与实际 workId 相等。锁定本人新建私有作品，无任何版本且资料未变，按原 work 和实际 version 重算整体 payload。仅在确认为唯一首个 ready、未发布、无审批、未公开，许可、文件清单、内容及版本摘要一致时提交成功回执。中途失败保留空作品对账，不追加版本或自动删除。

### 2. community

四项都绑定真实 `work_id,version_id,visibility`。`basis` 为 target 加 `version_digest,thread_revision`。后者是雅集生成的权威摘要，覆盖讨论、所属固定版本、可见性、锁定、内容、更新时间、回复修订及讨论设置，新建时覆盖作品讨论设置修订。仅雅集重建，网关按原值纳入 H。`payload` 是去掉业务键的完整调用参数。正文 1–4000 字，issue 标题 2–120 字。

- issue 必须带同作品 versionContextId。issue、comment 明示 internal 或 public，核实单条和作品设置的实际范围。public 必须作品和问题区均公开。comment 再绑 issue_id，只传 issueId、正文和键，无同一固定上下文或无当前发言权即拒绝。
- topic 固定 `workCard={workId,versionId}`，仅同件当前公开固定版。reply 再绑 topic_id，仅传 topicId、正文和键，雅集须从目标话题核出同件同版公开卡片，缺卡、跨作品或版本不可见拒绝。两者都展示公开影响。新话题不会通知参与者，回复提示可能通知符合条件的参与者。不得顺带创建或关联问题。

### 3. publish

仅本人私有作品的明确固定版，从 ready 到私有 published。仅当 `yaji_preview_action` 对应的雅集内部预览逻辑返回 allowed、无 blockers 和缺失权限、effect=immediate、无需审批才可申请。禁已公开作品、冲突、无变化和顺带公开。`basis` 取 `flows.publish` 的闭合投影。workId、versionId、digest、workRevision、snapshot 分别投影为 work_id、version_id、version_digest、work_revision、expectedSnapshot。保留 action、extent=version、approvalRequired、effect、replacesApprovalId、current、ifApplied。两态都只含 visibility、versionStatus、issuesVisibility、publicVersionIds、defaultVersionId。没有默认版或替换审批用空字符串。公开集合必须为空。展示实际默认版变化，不假定成为默认版。

### 4. share

另开决定并展示**整件**公开影响。锚定本人私有且已 published 的固定版，extent=work，条件公开版本集合必须恰为该版。已公开、多版会一起公开或需要先发版的场景拒绝，保留原入口。展示两态、默认版、公开版本、问题区、相关问题、是否需审批、待替换审批号和公开通知。首次公开按雅集现有规则可能把问题区改成 public，再次公开保留实际设置。

`basis` 在 publish 投影上必加 `affectedIssues`。由雅集专用事实查询提供当前可列示的未隐藏、未删除问题，按作品内 number 升序且唯一，每项仅 `{issue_id,number,title,visibility,publicAfter,thread_revision}`。publicAfter 按条件作品、问题区和单条均公开计算，内部问题不可自动转公开。无问题用空数组。有未获准展示却可能受影响的对象、不能完整列示或超出内部报文上限时拒绝，不截断。该投影是 M4 新要求，当前通用预览只给问题区设置。锁内重算清单，审批消费时再复核已绑定的影响，避免等待期间新增公开内容。

若 approvalRequired 为 true，effect 必为 pending_approval，明确展示会替换的原待审批记录。雅集实际会取消该作品原有待审批，发现预览未涵盖的替换对象必须拒绝。推进只创建待审批并回 `waiting,approval_id`，不能报已公开。独立管理员在雅集原入口审批，禁止本人审批、代办或自动推进。审批状态、申请人、目标、修订或影响有变化按雅集规则拒绝过时审批。无需审批时 effect=immediate，提交后核实实际公开集合和默认版。

### 任务约束

- start 仅传 workId、versionId、goal、业务键。`payload={workId,versionId,goal,action,expectedSnapshot}`，goal 与 action 均为当前族名。start 工具本身不接收 expectedSnapshot，雅集仍须在锁内复算影响。只有同一决定的已提交 start 可派生 advance，target 补 task_id 和 operation_id，revision=1，禁止首步凭空带 operation_id。
- 已有任务直接 advance 时，target 仅 work_id、version_id、task_id。basis 和 payload 另加 `taskId,revision`。两种 advance 均核对所有者、goal、固定目标、版本摘要、任务修订、前序步骤、当前 nextAction 与本族相同，强制传原 expectedSnapshot。通用接口允许省略，本协议拒绝省略。已创建任务的 advance 不能借用另一个任务或跨决定的 start 回执。
- finish、cancel 各需新预览和独立确认。`basis={work_id,version_id,task_id,goal,status,revision,nextAction,work_revision,version_digest}`，有审批时必加 `approval_id,approval_status`。`payload={taskId,revision,action}`，不能带 expectedSnapshot。finish 只可将 nextAction=finish 且已核实目标完成的任务结为 completed，关联审批须 consumed。cancel 只停止未结束任务并回 cancelled，不能撤销已提交动作或审批。等待独立审批期间禁止继续执行，取消须明示审批仍有效。
- 所有已存在任务的步骤回执必须为原 revision + 1，并核实 `agent_steps` 的 action、revision、operationId。普通 advance 回 active，等待审批回 waiting。核对回执后停止，不沿 nextAction 自动执行。

## 兑换、调用与核对

两模式固定公开 HTTPS POST `/oauth/token`，UTF-8 表单至多 16 KiB，精确七项见各自 `exchange.request`。`/mcp` 为唯一目标资源。禁止查询串、重定向、Cookie、Origin 和额外认证。仅允许登记的 RFC 7523 grant 和独立 private_key_jwt。保护头仅 `{alg:"RS256",typ:"JWT",kid}`，RSA 至少 2048 位。两份 aud 都为精确单字符串令牌端点。客户端 `iss=sub=client_id`，两证明各带同一写 profile，客户端必带 user_jti 等于已验用户 jti。jti 随机性与决定号相同，彼此不同。`iat ≤ now+2`、`iat < exp ≤ iat+60`、`now < exp`，客户端不晚于用户，用户不晚于登录与决定。按登记的签发者、用途、kid 选键，禁从证明取键或 URL。

雅集确认签名、登记和范围后，在事务中按实例、用途、签发者和 jti 原子消费双证明，持久去重到接受窗口结束。消费即使后续超时也不退。释放连接做 exchange 核验，再锁内复查过期、撤销水位、本地授权、身份映射及权限，按精确 (iss,sub) 只创建一次普通成员。冲突停止。仅回 `{access_token,token_type:"Bearer",expires_in,scope,resource,member_id}`，不透明令牌只存摘要，最多 60 秒且不晚于两证明、决定、会话与实时回查所给最早期限。禁止刷新和复用缓存。网关核对每个字段，成员必须与预览或已有绑定一致，空预览时固定首次兑换成员。换票 400 invalid_request、invalid_target、invalid_scope、invalid_client（含客户端重放）、invalid_grant（含用户重放），无法核验 503 temporarily_unavailable。

HTTPS POST `/mcp`，Authorization Bearer，MCP-Protocol-Version 2025-06-18，JSON-RPC 2.0。只允许 initialize、notifications/initialized、ping、tools/list、tools/call。逐次 use，发现仅该步一个工具。调用 params 只有 name、arguments，禁止 _meta、X-Yaji-Profile、额外 scope、whoami 和通用结果读取。内部报文与只读限制仍为 16 KiB，已区分的写 MCP 调用请求最多 1 MiB（含 JSON 转义开销），解码后仍守各字段上限。换票及单次 MCP 各 5 秒，总预算包含回查，拒绝慢读后沿用旧肯定结果。

核对 JSON-RPC id、无 error、isError=false，写成功的 `result.structuredContent` 仅 `{member_id,state:"committed",receipt}`，与 result 查询形状相同，文本通道不得多披露。由雅集从操作和业务结果投影，`operationId` 必为同一步的 op_ 标识。等待审批的 committed 只代表该步骤已入库。认证失败 401，越权 403，参数结构错误 -32602，超限 413，依赖不可用 503。业务错误可按现有 HTTP 200、isError=true、structuredContent.code 返回。processing、outcome_unknown、retry_same_key 都转原键核对，idempotency_conflict 停止并核查。反例的 403 access_denied 表示授权或网关校验拒绝，不能把失败映射成成功。

**最终核验与事务。** 不在数据库事务中等待人、模型、文件读取或一般远程请求。雅集先做预检、准备非公开临时对象，获取最终实时 use 后立即以短事务锁定身份、授权、目标和幂等记录，复算全部事实与参数、复查截止及本地撤销，确认无变化再落业务、绑定、回执、审批或通知出箱。期间如有排队、锁竞争或慢操作，退出后重新核验。也可在有界专用写连接上持锁做最后一次 use，必须另留回查容量，能力处理只读内存登记，不能等该锁。无跨库原子提交。已通过最后核验的在途操作仍可能提交，撤销后禁止新动作和向失效互动交付，保留原键审计，禁止自动补偿删除。

**结果协议。** `review-facts` 的 kind=result 传当前有效上下文的原首步选择、decision_id、原步骤 idempotency_key，可加同笔 operation_id。雅集按登记、模式、成员、身份绑定、资源、客户端、首步目标、原操作链、原键定位，复查可见性。禁止把通用缓存中的 user + tool + key 当授权。重放只回原投影，同键变参冲突。成功只回 `{member_id,state,receipt}`，pending（在途）、unknown（无确定记录或提交不明）、failed（已证明未提交）均只回 `{member_id,state}`。无记录不能推定失败。原决定过期时重新验证同主体、同目标的预览上下文，仅允许查旧键，禁止继承决定。原键和 operationId 不符拒绝。未知、不完整回执或丢包后先停止，禁止换业务键、换模式或另开决定重做。仅明确未提交且原决定仍有效才能同键同参继续。停写、失权、无法证明同一对象或超出可核对期限时由雅集授权审计人员处理，业务去重与结果证据不得随短票或签发占位清理。
