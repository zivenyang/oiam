# M5 运行、回退与联合验收

[设计与两仓清单](m5.md) · [线上字段](../contracts/m5/protocol.md) · [登记示例](../contracts/m5/registrations.json) · [本仓验证](verification/m5-local/README.md)

`m5-read-1` 的 [7 文件冻结清单](../contracts/m5.sha256) SHA-256 为 `f6799654b1cb16cd7fd0c5e452c54f321b966b182ff5a3d58d014d37ff22c336`。向量 SHA-256 为 `dff9b541526ba86211f878d6f186b74a358fa63ee1fd4ffab1b7809a726c80f5`。冻结后实现和运行说明单独维护。未改动 M4 摘要集合。

## 集中管理

先备份专属数据库、issuer、主密钥、各实例登记与对端水位，停止旧进程。在 [M2 配置](m2.md#oiam-配置) 上使用同一签发者、内部 CA、oiam 叶证书以及并蒂莲来源，显式加 `OIAM_M5=1`。缺省或 0 关闭。只有 M5 时可省略 OIAM_YAJI_INTERNAL_ORIGIN 和 OIAM_DELEGATION_ORIGIN，保留旧 Web、旧读写时沿用其全部环境。后者仅控制旧委托。M5 内部路由与 v1/v2/v3 共用私网端口。按[证书角色](../contracts/m5/protocol.md)另发每个调用方和每个实例的叶证书，禁止复用旧网关。只把公钥和公开登记经管理通道交给资源方。

在专用测试库执行下例前按部署注入 OIAM_DATABASE_URL、OIAM_ISSUER、OIAM_MASTER_KEY_FILE。实例参数依次为实例名、服务名、准入应用、资源公开 origin 和内部 origin。命令使用根目录 `make build` 生成的程序。示例先登记，核实接收端后再开通。命令不会授予 A 到另一个同类实例的访问权。

~~~sh
bin/oiam-admin migrate
bin/oiam-admin m5-client ai-cloud
bin/oiam-admin m5-client example-assistant
bin/oiam-admin m5-instance kb knowledge knowledge https://127.0.0.1:18404 https://127.0.0.1:18405
bin/oiam-admin m5-instance kb-east knowledge knowledge https://127.0.0.1:18406 https://127.0.0.1:18407
bin/oiam-admin m5-capability kb knowledge-read-1 knowledge:list
bin/oiam-admin m5-capability kb knowledge-read-1 knowledge:search
bin/oiam-admin m5-edge ai-cloud kb
sub=00000000-0000-4000-8000-000000000001
bin/oiam-admin grant knowledge "$sub"
bin/oiam-admin m5-policy "$sub" ai-cloud kb knowledge-read-1 knowledge:list on
bin/oiam-admin m5-instance-state kb on
bin/oiam-admin m5-client-state ai-cloud on
bin/oiam-admin m5-edge-state ai-cloud kb on
bin/oiam-admin m5-status
~~~

- `m5-instance` 建立或复用 applications 准入应用，不创建网页客户端。登记身份和地址固定，签名初始化中断可按原参数重试。更改端点先撤旧关系，另用新实例、证书、密钥和水位。每实例一个加密 RS256 签名用途，`m5-rotate kb` 只轮换 kb。客户端 JWT 验签键在目标 AS 配置，网关 mTLS 身份由 client_id 推导。静态信任不允许改变用户登录来源。
- 新客户端、实例和关系默认关闭。授权需服务、实例、能力、关系、主体、应用准入和具体策略齐全。能力由 internal/m5/profiles.go 明确支持，并要求接收方实时回显。检索需另发一条 knowledge:search 策略。雅集登记示例为 `m5-instance art yaji yaji https://127.0.0.1:18402 https://127.0.0.1:18403` 和 `m5-capability art yaji-read-1 yaji:read`。A 和 B 分别执行 m5-edge、m5-policy 及启用命令。**复用 yaji 准入要先核对旧权限**。旧 M3 可能按已有 yaji 应用准入允许首次读取。只想授予新关系时应选独立 app_id，避免新增旧应用准入。
- 同一状态重复设置或未知登记会报错。先看 `m5-status` 的 clients、instances、capabilities、edges、policies、legacy、streams。空集合可为 null。包含主体 UUID，限受信管理员。将示例中的 on 改成 off 分别撤能力、资源、客户端或边。命令在事务内废止该范围的在途码和旧票，生成独立失效事件。恢复只允许新互动。同一客户端的 interaction_id 在记录保留期间唯一，所有申请键即使用后失败也保留至少一天。
- `remove-grant APP UUID` 影响该应用所有实例。原 `revoke-session SID`、`disable UUID`、`enable UUID` 作用于同一平台会话或主体。登录来源退出、改密或停用继续从 v1 进入。每次登录校验后复查准入、用户和策略，M5 仅关联独立 admission_id，保留旧会话准入。源身份或认证时间变化时作废原登录。审计表 audit_events 以 m5_request、m5_jti_hash、client_id、resource、m5_profile、m5_scope、m5_generation 关联正向操作与策略变更。切勿导出凭据及原始确认报文。
- 每个实例独立持久队列。head 为连续序号，pending 表示未确认，retries 为待投中最大任务尝试计数（含对账重排）。先检查证书、端点、接收水位和冲突，再由资源 reconcile 重排。重排、积压和重试不阻塞其他实例。实时回查始终必要。保留原事件和审批记录，清理只回收过期占位、过期一天的 M5 授权记录和过验证期公钥。尚无事件归档或自动跨库恢复。
- 管理命令校验 OIDC 主密钥。密钥不可用时先在入口关闭 M5 并隔离流量。旧版 `revoke-delegation` 和 `revoke-write` 继续按 010 校验处理旧登记。新旧模式需分别处置。

## 012 和兼容回退

[012_multi_delegation.sql](../migrations/012_multi_delegation.sql) 的 SHA-256 为 `0e836627c2cd59a731fb83a08c0d118a5df2a0496bdb38c2fdf263ed62c60454`。使用只读 m5_legacy_edges 将固定网关、原资源和业务应用映射成旧关系，原策略、禁用、代次、写决定和幂等键继续由旧表裁决。没有复制出 M5 权限。保留旧来源事件资格及旧会话的 legacy_bound，纯 M5 会话不泄露给旧资源。旧应用访问权、写类别和新能力的管理互相独立。

1. 停止新入口，按模式核对在途决定和原业务回执。当前版本没有 M5 写入口，原写入按 [M4 回退](m4.md) 处理。先撤相关 M5 边和策略，确认收件水位，隔离异常实例。
2. 同一 012 二进制关闭 OIAM_M5 并重启，旧路径保留原配置。若原来仅 M5，关掉整组内部监听或恢复完整 M2 登记。每次守护进程启动作废上次在途 M5 授权和旧 M4 决定。**当前支持单守护进程**，启动第二个进程也会作废前者未过期授权。关闭时保留未投任务，重开后先核对水位再开放网关。
3. 不允许 011 二进制直接连 012。物理退回须停写并在隔离副本恢复配对备份，核对增量撤销、序列和业务提交后再决定切换。本轮只验证 012 同头开关回退。

## 独立复跑与交互示例

Go 1.27、Make、Docker PostgreSQL 16、Python 3.11+、PyJWT 2.10 至 2.x 与 cryptography。可通过 OIAM_M5_PYTHON 指向有依赖的解释器。缺省使用 uv 离线缓存。无缓存时先在独立环境安装依赖。CI 检查冻结清单、离线向量和 Go 测试，实际 HTTPS 参考端另跑 `make m5`。

~~~sh
make m5-vectors
make m5
make m3.5 m4-vectors
export OIAM_TEST_CHROME='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
export OIAM_TEST_M5=1
export OIAM_M5_PYTHON="$(uv run --offline --with 'PyJWT>=2.10,<3' --with cryptography python -c 'import sys;print(sys.executable)')"
./scripts/integration.sh -v ./...
~~~

[两个独立参考程序](../contracts/m5/peers.md)只在回环运行。下例**另外显式授予 B 到示例知识库**，与拒绝 B 到未登记知识库的测试隔离。生成器要求新目录，证书约两小时到期。只复制各自目录到同机临时位置即可。私钥和临时测试口令文件留在对应目录，禁止提交。

~~~sh
"$OIAM_M5_PYTHON" -B scripts/m5_peers.py --demo .local/m5-demo
(cd .local/m5-demo/knowledge && "$OIAM_M5_PYTHON" -B example-knowledge.py knowledge.json)
# 另一个终端使用同一个解释器
(cd .local/m5-demo/assistant && "$OIAM_M5_PYTHON" -B example-assistant.py assistant.json)
~~~

用本地安全查看器读取 assistant.json 中 password_file 指向的测试口令。按提示确认 knowledge_list，只应看到 kb-01 的 Alpha。改为 knowledge:search 后重新运行，确认 knowledge_search，输入 MCP。退出时撤销，资源端复核并回执。参考知识库单进程一个签发者和模式，支持该域多个客户端。SQLite 中的身份事件冲突会持久隔离，须人工核对原件和权威水位，在副本中修复冲突才能恢复。测试身份、静态映射及 JSON 文档仅供开发。

## 联合入口

三仓同级时，在 oiam 根目录执行 `M5_DRIVER="$PWD/scripts/m5_joint/driver.py" make m5-joint MODE=all`。按[联合验收报告](verification/m5-joint-20261225/README.md#复跑)准备同一源码的 M3.5、M4 和并蒂莲 047 回退报告。可用 M5_EVIDENCE_DIR 指定三份文件所在的本地目录。内置驱动默认检查 docs/verification/m5-joint-20261225 下的记录。HEAD 或工作树源码变化后须重新生成对应证据。运行时按模式重建临时库并启动产品与参考端，拒绝缺失、失败、过期或重复的检查项。仅调试产品链路时可执行 `./scripts/m5_joint/run.sh all`。

内置驱动另接收本机 Go、uv 缓存路径和可选的 PG_BINDIR、M5_EVIDENCE_DIR。双边网络验证依赖 macOS sandbox-exec。其他环境可提供经过审阅的本地驱动，保留同样的出站隔离及验收要求。

`M5_DRIVER=/absolute/path/to/driver make m5-joint MODE=all`。默认先 direct 后 central。支持分别选模式。先比对两仓向量副本，缺件返回 2。外部驱动以临时目录为 cwd、HOME、TMPDIR，只继承 PATH。位置参数依次是模式、清单摘要、三仓父目录。驱动自行建立隔离运行环境，只在 stdout 输出一个 ≤16 KiB UTF-8 JSON 对象，成功退出 0。禁止凭据、原始日志或用户信息。入口核对证据格式、版本和清单，不能替代现场取证。

| 字段 | 要求 |
| --- | --- |
| mode / version / manifest_sha256 | 对应位置参数、m5-read-1、清单摘要 |
| products | ai-cloud 和 yaji 为 real，example-assistant 和 example-knowledge 为 reference。oiam 集中 real、双边 absent |
| heads | oiam、ai-cloud、yaji 三个完整 Git HEAD 字符串，另存工作树差异摘要供追溯 |
| migrations | 同三键，实际数据库迁移头字符串。oiam 集中 012、双边 absent，另外两端至少 046 / 0044，实际支持版本需按发布记录核实 |
| checks | 下列全部且仅这些键，值必须为 JSON true |

共同项为 `a_yaji a_knowledge b_yaji b_knowledge_denied shared_member independent_members knowledge_acl instance_rotation client_revoke instance_disable capability_revoke write_family_stop global_disable offline_delivery reconciliation restore_denied upgrade same_head_rollback oauth_consent`。集中加 `source_handoff`，双边加 `no_platform_process no_platform_config no_platform_db no_platform_traffic`。驱动必须实际走本人聊天、来源交接、助手和雅集，核对权限数据、故障时其他目标收件及恢复后的旧票拒绝。没有实际业务端时只报告独立验收，不得用 scripts/m5_peers.py 冒充产品驱动。
