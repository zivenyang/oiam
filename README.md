# oiam

oiam 是并蒂莲（ai-cloud）和雅集（yaji）的统一身份服务。目标是让用户沿用已有账号登录并蒂莲，点击作品链接即可进入雅集，也能在聊天里直接查询自己的作品。

**当前阶段为 M0 工程初始化。** 可运行的服务只提供进程和数据库健康检查。OIDC 授权码流程已在隔离测试中跑通，正式登录、跨服务委托和撤销仍在[路线图](docs/roadmap.md)中。请勿将当前服务作为生产身份提供方。

[架构与信任边界](docs/architecture.md) · [里程碑与验收](docs/roadmap.md) · [依赖版本](go.mod)

## 本地运行

需要 Go 1.27、Make、OpenSSL、Docker 和支持 `up --wait` 的 Docker Compose v2 或更高版本。运行竞态测试还需要可用的 C 编译器。

```sh
git clone https://github.com/zivenyang/oiam.git
cd oiam
make dev
```

`make dev` 在本机编译并启动 `oiamd`，通过 Compose 创建独立的 PostgreSQL 16 开发库。首次启动会生成只供本地使用的随机密码，保存在 Git 忽略的 `.local/pg-password`。请将它与开发卷一起保留。

在另一个终端检查服务。

```sh
curl -i http://127.0.0.1:18090/livez
curl -i http://127.0.0.1:18090/readyz
```

| 接口 | 正常 | 数据库不可用 |
| --- | --- | --- |
| `GET /livez` | 204 | 204 |
| `GET /readyz` | 204 | 503 |

在前台按 Ctrl+C 停止服务，然后运行 `make db-down` 停止开发数据库并保留数据卷。端口冲突时可以用 `OIAM_LISTEN_ADDR=127.0.0.1:18091 OIAM_DEV_PG_PORT=15440 make dev`。

## 配置和检查

| 环境变量 | 适用范围 | 默认行为 |
| --- | --- | --- |
| `OIAM_LISTEN_ADDR` | 服务监听地址 | `127.0.0.1:18090` |
| `OIAM_DEV_PG_PORT` | 本地 Compose 端口 | `127.0.0.1` 上的 `15439` |
| `OIAM_DATABASE_URL` | 独立运行 `bin/oiamd` 时必填 | `make dev` 自动使用本地开发库 |

已有独立测试库时，运行 `make build`，通过环境变量注入 `OIAM_DATABASE_URL` 后启动 `./bin/oiamd`。请勿使用并蒂莲或雅集的业务库。当前就绪检查只执行连接探测，不创建或修改业务表。

```sh
make check    # 格式、依赖、go vet、竞态测试和本机构建
make cross    # 生成 bin/oiamd-linux-amd64 和 bin/oiamd-linux-arm64
```

上述检查不依赖正在运行的数据库。CI 对主分支推送和拉取请求执行相同检查。

## 代码入口

- [cmd/oiamd](cmd/oiamd/main.go) 负责配置读取、HTTP 服务与优雅退出。
- [internal/health](internal/health/handler.go) 将进程存活与 PostgreSQL 就绪分开判断。
- [internal/oidcop](internal/oidcop/interop_test.go) 使用 ZITADEL 的 Go 协议库和 CoreOS 客户端，在临时 TLS 服务中验证 PKCE S256、授权回调、签名、用户 UUID 和 `platform_sid`。上游示例存储只参与测试。

首版由并蒂莲保留密码、LDAP、UniGate 登录与账号绑定。oiam 提供身份和委托，雅集独立校验作品权限。生产接入前需完成真实会话、数据库并发、撤销和回退验收。
