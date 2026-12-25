# oiam

oiam 是独立的 Go 身份服务，面向并蒂莲和雅集提供统一的平台身份。M2 网页单点登录与跨服务身份生命周期已通过独立验收和[三服务本地联调](docs/verification/m2-joint-20261222/README.md)。服务可独立启动，在 PostgreSQL 16 中保存应用登记、授权事务、平台会话、撤销状态、签名密钥和审计记录。

`oiamd` 通过独立 mTLS 接口回查并蒂莲登录状态、确认浏览器事务、核验应用准入并向雅集投递撤销事件。未配置来源时 `/login` 返回 503。模拟身份仅存在于测试二进制。就绪检查只反映数据库连通性。真实组织目录、生产拓扑验证及试点发布待完成。

[M2 联调与证书](docs/m2.md) · [M2 夹具](contracts/m2.json) · [M3 只读委托与验收](docs/m3.md) · [M3 夹具](contracts/m3.json) · [M3 三服务联调与复跑](docs/verification/m3-joint-20261222/README.md)

[架构与实施决策](docs/architecture.md) · [独立部署与可选的统一身份服务](docs/identity-and-delegation.md) · [跨服务契约 v1、v2 与 v3](contracts/README.md) · [路线图与回退](docs/roadmap.md) · [依赖版本](go.mod)

[M3.5 双边直连与五种部署验收](docs/m3.5.md) · [直连契约](contracts/m3.5.md) · [配置和共享向量](contracts/m3.5.json)。运行 `make m3.5` 独立检查契约和合成对端。运行 `make m3.5 SCENARIO=all` 执行[五种部署联合验收](docs/verification/m3.5-joint-20261224/README.md)。

[M4 受控写入与独立验收](docs/m4.md) · [集中 v3](contracts/m4-central.md) · [双边写 v1](contracts/m4-direct.md) · [两端接入清单](docs/m4-integration.md)。契约已冻结，四类写入均默认关闭。运行 `make m4-direct` 离线核对双边向量与合成对端。运行 `make m4-joint MODE=all` 验证集中与双边写入。两种路径各自通过人工和自动审批配置，详见[本机联合报告](docs/verification/m4-joint-20261224/README.md)。

[M5.0 契约与两仓交接](docs/m5.md) · [集中管理、参考程序和联合入口](docs/m5-operations.md) · [独立验证](docs/verification/m5-local/README.md)。012 支持显式多方只读委托，默认关闭。运行 `make m5` 验证迁移、撤销和两种模式的独立参考端。双边与集中均已通过[本机三仓联合验收](docs/verification/m5-joint-20261225/README.md)，第二客户端和知识库使用参考程序。复跑前按报告准备同一提交的回归记录。

## 运行和验证

需要 Go 1.27、Make、支持 `req -addext` 的 OpenSSL、Docker 和支持 `up --wait` 的 Docker Compose。竞态测试需要可用的 C 编译器。

```sh
make integration
make m2
# 仅在需要持久化的本地开发库时运行
make dev
```

`make integration` 通过 Docker 创建独立 PostgreSQL 16，使用随机回环端口和随机密码。测试按临时 schema 隔离，退出时移除容器和匿名卷。测试中的 CoreOS 客户端通过本地 TLS 完成发现、登录、换码、验签和 UserInfo，并验证并发、重启、失效和密钥轮换。仅使用合成身份，测试不会跟随跳转访问外部站点。

`make m2` 单独运行身份接入、证书、版本、事件、契约和 Web SSO 测试。`OIAM_TEST_CHROME` 设置为 Chrome 或 Chromium 的绝对可执行路径后，`make integration` 和 `make m2` 还会运行三域浏览器测试，也可单独执行 `make m2-browser`。手工联合开发使用独立的 `make m2-dev`，见[操作说明](docs/m2.md)。

`make m3` 在临时 PostgreSQL 16 上运行只读委托专项，`make m3-dev` 启用本地只读委托。`make m4` 另跑共享报文、真实 CLI、010 升级和 mTLS 写入专项。没有可用 Docker 时，可通过 `PG_BINDIR` 指定宿主 PostgreSQL 服务端目录，使用 `./scripts/integration-local.sh` 创建独立回环测试库。详见 [M3 说明](docs/m3.md)。

`make dev` 构建两条命令，启动持久化的 Compose 开发库，自动迁移并在前台启动 HTTPS 服务。第一次运行会在 Git 忽略的 `.local/` 下生成开发库密码、主密钥和回环证书。另开终端检查服务。

```sh
base=https://127.0.0.1:18090
curl --cacert .local/dev-cert.pem -i "$base/livez"
curl --cacert .local/dev-cert.pem -i "$base/readyz"
curl --cacert .local/dev-cert.pem "$base/.well-known/openid-configuration"
curl --cacert .local/dev-cert.pem "$base/keys"
```

| 端点 | 正常 | 数据库不可用 |
| --- | --- | --- |
| `GET /livez` | 204 | 204 |
| `GET /readyz` | 204 | 503 |

按 Ctrl+C 停止服务，`make db-down` 停库并保留卷。将 `.local/pg-password` 和 `.local/master-key` 与对应开发卷一起保留，限制其访问权限。首次初始化前可用 `OIAM_LISTEN_ADDR=127.0.0.1:18091 OIAM_DEV_PG_PORT=15440 make dev` 选择其他端口。开发 issuer 取自 HTTPS 监听地址。服务先占用端口再初始化数据库，端口冲突时不会写入 issuer。开发库首次初始化成功后必须沿用原地址，管理命令也使用相同变量。只有启动服务时才会生成或续期本地 TLS 证书。

## 管理与配置

`make admin` 操作同一个本地开发库。首次登记客户端前，用仅当前用户可读的文件保存独立的高熵随机密钥。下面的回调是保留示例地址。

```sh
make admin ARGS=migrate
(umask 077 && set -C && openssl rand -hex 32 > .local/client-secret)
OIAM_CLIENT_SECRET_FILE=.local/client-secret make admin ARGS='register yaji yaji-web https://rp.example.test/api/auth/oidc/callback'
make admin ARGS='grant yaji 00000000-0000-4000-8000-000000000001'
```

| `oiam-admin` 参数 | 操作 |
| --- | --- |
| `migrate` | 旧库先核对 issuer，再应用内嵌迁移并校验 OIDC 密钥。所有命令核对 issuer 和迁移，委托管理命令单独校验登记资源和主密钥 |
| `register APP CLIENT CALLBACK` | 登记静态机密客户端，允许重复登记或增加精确 HTTPS 回调。回调不带查询、片段或通配符，不覆盖原密钥 |
| `grant APP UUID`、`remove-grant APP UUID` | 授予或撤去应用访问权。重新授权不会恢复先前的码和访问令牌 |
| `disable UUID`、`enable UUID` | 本地停用或启用主体并推进准入策略版本。停用撤销关联平台会话，上游主体版本只由并蒂莲决定 |
| `revoke-session SID` | 撤销指定平台会话 |
| `rotate` | 轮换 OIDC 签名密钥，旧公钥继续发布 10 分钟 |
| `rotate-delegation` | 仅轮换委托 RS256 密钥，旧公钥继续发布 10 分钟。新公钥集超过 16 KiB 时整笔回滚 |
| `revoke-delegation UUID`、`restore-delegation UUID` | 仅对与守护进程登记资源匹配的实例禁用或恢复指定主体的内置委托，保留 Web 和第三方授权 |
| `enable-write UUID FAMILY`、`revoke-write UUID FAMILY` | 按主体开关 draft、community、publish 或 share，保留查询。总委托撤销覆盖全部读写 |
| `cleanup` | 清理过期授权请求、访问令牌、会话、确认及委托幂等记录和已结束验证期的旧公钥 |

独立运行时使用 `make build` 产生的 `bin/oiamd` 和 `bin/oiam-admin`。仅连接专属 oiam 数据库。启动和运维命令会写入数据库，需要建表及迁移权限。

| 环境变量 | 约定 |
| --- | --- |
| `OIAM_DATABASE_URL` | 必填的 PostgreSQL 连接配置，通过部署环境注入 |
| `OIAM_ISSUER` | 固定 HTTPS origin，小写规范主机名，省略默认端口，无路径、尾斜杠、查询或片段 |
| `OIAM_MASTER_KEY_FILE` | 必填，32 字节安全随机数编码为 64 位十六进制，文件权限 0600 或更严格 |
| `OIAM_TLS_CERT_FILE`、`OIAM_TLS_KEY_FILE` | 服务端必填，PEM 证书与私钥。证书须有效且覆盖 issuer 主机 |
| `OIAM_LISTEN_ADDR` | 服务默认监听 `127.0.0.1:18090`，对外 Host 须对应 issuer |
| `OIAM_CLIENT_SECRET_FILE` | 仅登记时需要，32 至 256 个随机 URL 非保留字符，文件权限同主密钥 |
| `OIAM_DELEGATION_ORIGIN` | 可选，单个雅集公开 HTTPS origin，设置后须同时配置 M2 内部监听。缺省关闭内置委托 |
| `OIAM_M5` | 显式设 1 开启 M5 集中模式，沿用并蒂莲来源。仅 M5 时可省略旧雅集地址。见[运行说明](docs/m5-operations.md) |
| `OIAM_DEV_PG_PORT` | 只供本地 Compose 使用，默认回环端口 15439 |
| `OIAM_TEST_DATABASE_URL` | 仅供直接执行 Go 集成测试时指向专用回环库 `oiam_test`，`make integration` 自动配置 |

M2 的七个服务端配置项详见[接入配置](docs/m2.md#oiam-配置)。全部省略时关闭内部监听、远端登录及事件工作进程。只配置一部分会阻止启动。

### 数据库升级

先停止旧进程，保留数据库和配套主密钥的备份，再用同一 issuer 启动新版或执行 `oiam-admin migrate`。旧程序会拒绝未知迁移，回退须使用匹配迁移版本的程序与数据，并先核对撤销状态。

- 004 将现存会话的来源引用摘要写入独立表。清理会话后仍保留摘要，防止重复使用同一次登录。升级前已经清理的引用无法从旧库还原。
- 005 将已绑定 issuer 的旧库视为已初始化。若当前签名密钥缺失，服务和管理命令均会停止，需核对并恢复原密钥数据。只有新安装可以创建第一把密钥。
- **006 使 M1 的会话、授权请求、授权码和访问令牌失效，用户需要重新登录。** 旧摘要不能还原为可回查的来源引用。保留来源摘要、issuer、签名密钥、客户端、准入、停用状态与审计。新增主体状态、策略版本、登录映射、确认幂等表和一次性完成码摘要。
- 007 增加事件收件表和持久任务表。备份恢复须核对来源引用摘要、主体版本、准入版本及其序列、受阻主体、撤销记录和未完成任务。详见[恢复步骤](docs/m2.md#事件与恢复)。
- 008 增加主体快照入队标记和对账任务修订号。从 007 升级时保留现有会话、任务 ID、重试时间及隔离状态。迁移只根据仍在队列里的任务回填标记，历史漏发需另行核对。
- 009 增加委托密钥初始化标记、独立委托策略和一次性签发记录。保留 M2 数据。[关闭与回退](docs/m3.md#关闭与回退)须保留迁移头和撤销记录。
- 010 固定每个 issuer 的委托资源，增加独立的管理校验值。已有唯一资源自动沿用。升级后先用正确的 `OIAM_DELEGATION_ORIGIN` 启动一次 `oiamd` 完成登记，再使用委托管理命令。历史资源冲突时[按说明核对](docs/m3.md#迁移与启动)。
- 011 增加独立写策略、预览与步骤绑定和签发审计。保留 010 登记及禁用。每次守护进程启动使存量写决定失效。详见 [M4 升级与回退](docs/m4.md#停写与回退)。
- 012 增加多实例登记、关联策略、独立短期授权与撤销流。保留旧信任和历史状态。启动会废止未过期 M5 授权，回退保留 012，见 [M5 操作说明](docs/m5-operations.md)。

OIDC 签名轮换使用 `rotate`，保留主密钥。丢失或直接替换主密钥会使原签名私钥无法解密，重启将失败。备份和恢复应配对验证数据库、主密钥、issuer 及撤销状态。禁止在日志、工单、提交和测试报告中记录凭据、授权码或完整回调查询。

## 协议范围与检查

内部 mTLS 端口另有 [v1 委托申请、v2 公钥与状态回查](contracts/README.md#内置-mcp-委托)。下表列出公开接口。

| 方法和路径 | 能力 |
| --- | --- |
| `GET /.well-known/openid-configuration`、`GET /keys` | 固定 issuer、受限发现元数据和 RS256 公钥 |
| `GET` 或 `POST /authorize` | 登记客户端，精确回调，仅 `openid`、`code`、query、PKCE S256，必填 `state` 与 `nonce` |
| `GET /login`、`GET /authorize/callback` | 转至并蒂莲固定同源页，恢复后向已登记回调发码 |
| `GET`、`POST /login/resume` | 清除片段、同源提交、校验原浏览器 Cookie 并原子消费完成码 |
| `POST /oauth/token` | `client_secret_basic`、表单、原回调及 verifier，签发 ID Token 与不透明访问令牌 |
| `GET` 或 `POST /userinfo` | 仅接受 Authorization Bearer，返回 `sub` 与 `platform_sid` |
| `POST /revoke` | 机密客户端以 Basic 认证撤销自己的访问令牌 |
| `POST /logout` | oiam 本域退出，要求同源 Origin 与退出 Cookie，返回 204。未实现 RP-Initiated Logout |

授权、换码和撤销的 POST 请求仅接受 `application/x-www-form-urlencoded`，参数只从表单读取，拒绝重复参数和查询串。换码缺少 `grant_type` 或值为空时返回 `invalid_request`，不支持的类型返回 `unsupported_grant_type`。

不提供动态注册、隐式、密码、设备、刷新、令牌内省或后台委托。OIDC ID Token 仅用于登录验证，禁止当作 API 或 MCP 令牌。尚未执行 OpenID Foundation 一致性认证。

```sh
make check        # gofmt、依赖、go vet、竞态测试及本机构建
make cross        # 两条命令的 Linux amd64、arm64 纯 Go 构建
make integration  # 全新 PostgreSQL 上执行完整竞态测试
```

未设置专用测试库时，`make check` 会跳过 PostgreSQL 用例。GitHub Actions 对主分支推送与拉取请求执行上面三项检查。
