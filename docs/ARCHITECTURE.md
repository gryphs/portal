# Portal 架构与信任边界

本文记录起始设计。交付前会根据测试结果修订。安全目标是让受信管理网内的 Linux 管理员通过一台主机操作已登记节点，减小凭据泄露、误操作和权限扩散的风险。

## 数据流

```text
管理浏览器
   │  HTTPS / WSS • 固定端口 11888
   ▼
Portal（非特权 Linux 进程）
   ├─ 本地静态资源 • 会话 • 同源策略 • 权限检查 • 操作审计
   ├─ 加密的数据记录 ── bbolt 单写事务
   ├─ 密钥材料 ────── 独立于数据库
   └─ 主机指纹校验 ── SSH PTY / 固定命令 / SFTP
                          ├─ Linux A
                          └─ Linux B
```

- 首次管理员由本机命令行创建。没有默认口令、公开注册或远程抢占初始化入口。
- 默认使用自签名证书，支持 IP 地址 SAN。首访前要通过可信渠道校验证书 SHA-256 指纹。浏览器中终端与页面共享相同的 HTTPS 主机和端口。
- 接入节点时先取得公钥指纹，管理员须通过独立渠道核对。保存时再连接并校验指纹，成功后持久化。后续所有连接都固定指纹。变更地址或身份时不能把旧密码转发到新的地址。
- 仅管理员能配置 SSH 凭据。浏览器不会收到已存储的私钥、口令或其密文。终端具有登录账号的完整权限，须按远程 root 同等级别授权。
- 读取状态、发起写操作、交互式终端分开授权。浏览器传入的模块参数必须经服务端校验。除终端外，协议中不提供任意 shell 命令接口。
- 常规运维走固定命令与标准工具，文件操作使用 SFTP。主机不可达、工具缺失、权限不足和空数据需要分别显示。禁止用样例冒充采集结果。
- 不能对抗已控制平台运行进程、系统 root 或管理浏览器的攻击者。监控、隔离、异机备份、可信证书分发与 SSH 密钥撤销需配套部署。单机部署不承诺多租户强隔离或跨主机自动故障切换。

## 验证路线

1. 核心存储、认证、加密、审计的单元及并发测试。
2. 真实 SSH 握手、指纹变更阻断、命令和 SFTP 协议测试，所有写测试限定在临时隔离环境。
3. HTTP/WS 的越权、跨站、过期、断线回收及错误信息检查。
4. 实际浏览器在桌面、窄屏、键盘交互下验收。核对静态资源离线可用，验证 HTTPS IP 入口。
5. 非生产路径验证安装、重装保护、卸载保留数据和恢复。检查单文件依赖、版本、校验和与供应链报告。

## 参考

- [OWASP 密码存储](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)和[会话管理](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP WebSocket 安全](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)和[秘密管理](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [Go SSH 客户端接口](https://pkg.go.dev/golang.org/x/crypto/ssh)
