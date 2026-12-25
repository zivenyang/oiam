# m5-read-1 参考端

两端独立 Python 3.11+ 进程，复制 examples 下 common.py、对应 example-knowledge.py 或 example-assistant.py 和本地 JSON 到空目录。安装 PyJWT[crypto] 2.x，运行 `python3 example-knowledge.py knowledge.json` 或 `python3 example-assistant.py assistant.json`。工作目录私有，配置和私钥 0600，使用专属空 SQLite 文件，禁止共享。示例文件见 [registrations.json](registrations.json)，其中 assistant、knowledge 可单独导出。所有 origin 在参考进程中用 https://127.0.0.1:非特权端口。公共证书由 public_ca 验证，内部按 ca 及唯一 URI SAN 验证。私钥为 PEM RSA，证明 kid 为登记值。联合测试替换主机、端口、证书、素材、主体和全部秘密。

- knowledge 在 resource 去掉 /mcp 的地址监听公共 token、MCP，internal 监听 capabilities、events。按 registrations 中的 target 登记逐客户端公钥 JWKS 和权威 authority，按 members 将 sub 显式映射到本站成员。documents 含 id、title、body、members。未知主体拒绝，空结果不是异常。
- assistant 是本机前台交互命令，一次进程执行一个请求，要求真实终端，输入私有测试口令、工具名及必要的 query，显式确认后才处理。只允许配置的一个 T，切换目标用单独配置。whoami 自动执行。集中打印 interaction_id，由本人通过并蒂莲已登录确认页核对 T 和该号，输入返回的 context_code，使用网关 mTLS 调 delegations。禁止输入 login_sid 或自报 sub。双边使用单独本地测试身份、授权私钥和 authority 监听 jwks、access-status、reconcile，运行中可撤销当前授权，按原库重启补投。两种模式仅打印核对后的本人和列表。集中撤销由 oiam-admin 执行。
- 密码文件 password_file 存本机高熵随机测试口令，人工输入不回显。central 配置需要网关证书和私钥。direct 去掉集中项，改用 direct_assistant 示例的独立证书、委托私钥、本地 sub 和持久库。双边对端依协议只认本地权威，资源配置替换为 direct_registration。后端自有 UI 和内部调用可以不同，线上字段以 protocol.md 为准。
- 实际业务入口分别是并蒂莲本人聊天和雅集 MCP。基线并蒂莲尚无 M5 确认页，雅集尚无 M5 登记。开发时可用合成来源与雅集替身验证报文，必须单独标明，不能当作真实三仓验收。
