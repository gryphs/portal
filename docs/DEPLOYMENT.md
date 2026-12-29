# 部署与入口诊断

## 核验 HTTPS 入口

`portal status` 检查 systemd 服务状态。`portal health` 通过固定端口 11888 实际连接一次登录页和匿名会话接口。两者都可在线使用。检查不会带密码或 Cookie，不读取主密钥，不接触节点，也不会尝试管理员登录。需要准确的系统时钟。

```sh
sudo /usr/local/bin/portal health
sudo /usr/local/bin/portal health --ip=10.60.0.10 --json
./portal health --data-dir=/srv/portal/state --ip=::1
```

默认检查 127.0.0.1。若 `--bind` 只监听指定 IP，使用该 IP。若 `--web-cidr` 不允许平台主机自身访问，请在允许访问的管理机上检查。先从可信的平台控制台或已验证的管理连接导出**公共**证书，在管理机核对 SHA-256 指纹后使用同一份 Portal 程序。无需把数据库或主密钥复制到管理机。

```sh
# 在平台主机上
sudo /usr/local/bin/portal cert
sudo /usr/local/bin/portal cert --pem > portal.crt

# 在允许访问的 Linux 管理机上
./portal health --ip=10.60.0.10 --cert-file=portal.crt --json
```

检查仅接受 IPv4 / IPv6 字面量。使用 TLS 1.3、独立的证书信任集、标准时间及 IP 校验，另要求服务端叶证书和给定证书完全一致。不走 HTTP 代理，不跟随重定向。首页应包含 Portal 入口，匿名访问 `/api/session` 应返回 HTTP 401 与 `expired`。8 秒内检查通过则退出码为 0。`--json` 在成功时输出地址、TLS 与 HTTP 版本、指纹、过期时间和总耗时。失败时标准错误输出原因，退出码非零。

此检查无法证明浏览器已信任证书、WebSocket 通道可用、数据库可写或远程 SSH 可达。证书轮换后需独立核对新指纹并重新分发公钥证书。

## 浏览器无法连接终端

登录后进入「平台设置 → 终端连接诊断 → 检测连接」。三次定长的二进制请求和响应都通过后显示各自往返耗时。耗时含浏览器事件调度，不能代表远程 SSH 的延迟。检查只允许当前页面的登录会话使用，10 秒内结束，每个账号同时最多一个。不会开启 shell 或触发节点探测。

- 若 WSS 握手失败，检查浏览器证书信任、当前登录、网关 WebSocket 支持和 11888 直连限制。重新验证证书，避免跳过证书检查。
- 若 WSS 收发正常而单个节点失败，核对 SSH 网段、连接端口、节点状态及固定指纹。指纹变化须由节点管理员独立确认。
- 若连接正常而长时间无操作后关闭，区分网络设备空闲超时、平台 30 分钟无用户活动、绝对会话上限与成员授权到期。详见[终端手册](TERMINAL.md)。
