# 部署与入口诊断

## 选择运行方式

在管理网中准备专用的 Linux 主机，校准时钟，保留独立控制台，准备本地持久存储。确保 11888/TCP 空闲。平台不直接修改主机防火墙，不申请远端端口转发。入口只使用 HTTPS 与同源 WSS。请在上游防火墙同时限制入站 11888 与平台的 SSH 出站范围。

| 场景 | 程序与权限 | 持久状态 |
| --- | --- | --- |
| 系统服务 | root 执行安装和维护，systemd 以动态用户运行 Portal | `/var/lib/portal`，主密钥 `/etc/portal/master.key` |
| 独立前台 | 以专用普通用户执行 `run`，用 Ctrl+C 或 SIGTERM 停止 | 默认 `$PWD/.portal`，建议把 `--key-file` 放入另一私有目录 |
| 干净主机恢复 | 准备相应版本、快照和原密钥，先 `restore`，再安装或启动 | 参照[恢复手册](RECOVERY.md)，不覆盖任何现有实例 |

## 安装 Linux 服务

需要实际运行 systemd 的系统，`/usr/bin/systemctl` 版本至少 247，并支持 [systemd 凭据](https://systemd.io/CREDENTIALS/)、动态用户和服务隔离。`/usr/local/bin`、`/etc/systemd/system` 和 `/var/lib` 等父目录应已存在，归 root 所有且不可由组或其他用户写入。请为服务保留 `portal-svc` 名称。受限容器或未提供 systemd 的发行版可使用独立模式。

以下示例使用本机网卡 `10.60.0.10`、管理来源 `10.60.0.0/16` 和子服务器 `10.80.2.0/24`。根据实际网络修改，已做地址转换时，`--bind` 仍须是本机 IP，`--san` 可另含管理人员访问的映射 IP。单个来源或目标使用 `/32` 或 `/128`。更多策略见[入口和目标范围](ACCESS.md#管理网入口和-ssh-目标范围)。

```sh
# 在设置执行权限和安装前，先核对下载文件的 SHA-256
chmod 0755 ./portal
./portal version
./portal unit --bind=10.60.0.10 --web-cidr=10.60.0.0/16 --ssh-cidr=10.80.2.0/24
sudo ./portal install --bind=10.60.0.10 --san=10.60.0.10 \
  --web-cidr=10.60.0.0/16 --ssh-cidr=10.80.2.0/24
sudo /usr/local/bin/portal status
sudo /usr/local/bin/portal cert
```

`unit` 只输出计划中的服务单元。`install` 先检查已有受管记录、同名服务和路径。首次安装时，按终端提示输入自选的管理员账号名和密码。`init` 和首次 `run` 使用相同的提示。账号名以英文字母开头，长度 2–40，可包含字母、数字、点、横线与下划线，按小写保存。密码至少 15 个字符，至多 512 字节。安装器部署程序和 `portal.service`，启用服务并等待就绪。

自动部署时须同时指定 `--admin` 和 `--password-stdin`，从受保护的管道输入一行密码。请使用密码管理器生成长且唯一的口令，避免经命令行、环境变量、shell 历史或日志传递。平台主机管理员有权重置账号和撤销验证器。

[systemd 对动态身份的规定](https://man7.org/linux/man-pages/man5/systemd.exec.5.html#USER/GROUP_IDENTITY)允许复用已有的同名静态账号。安装器检查本机 `/etc/passwd`、`/etc/group` 的名称和成员冲突。服务启动时检查凭据目录、动态 UID/GID 范围 61184–65519 和本机静态身份占用，再读取主密钥。如使用 LDAP 等外部目录，请在目录服务侧独立保留名称和范围。发生冲突时检查账号来源，避免直接删除其他应用使用的账号。仍可停止或卸载受管实例。

服务锁定核心转储，使用 `DynamicUser`、`LoadCredential`、`NoNewPrivileges` 和严格的文件系统写入范围。`/var/lib/portal` 可能是 systemd 管理的链接。不要修改其归属或权限。数据库 `portal.db` 与公共证书 `portal.crt` 在状态目录内。程序和主单元的散列、版本、网络选项由 `/etc/portal/installation.json` 管理。请勿手改受管文件。在 `portal.service.d/` 使用本地覆盖时，应复核最终单元和权限。安装器不代为验证或移除本地覆盖文件。

## 本机反向代理

Portal 始终监听 `127.0.0.1:11888`。指定其他本机 IP 时两处同时监听。省略 `--bind` 仍监听所有接口。如只允许代理和本机访问，显式使用 `--bind=127.0.0.1`。本机端口被占用时启动会失败，升级前请先排除冲突。

把以下示例中的 `portal.example.com` 换成实际域名。在同一台主机上准备一个独立的 HTTPS 站点，外部使用 443 和域名证书，根路径全部转发到 **`https://127.0.0.1:11888`**。设置域名不会改动 Portal 自签名证书，不需要把外部域名加入 `--san`。

**已有安装**　先[备份并校验](RECOVERY.md#备份)，安排维护窗口。使用受管目录外已核对过的新版可执行文件，升级会中断活动终端和传输。以下命令保留已有监听 IP 和网段配置。若原服务已停止，升级后需另行启动。

```sh
sudo ./portal upgrade --proxy-domain=portal.example.com
sudo /usr/local/bin/portal status
```

**新装或独立运行**　选择下列一种方式。独立运行时每次启动都要传入域名。

```sh
sudo ./portal install --bind=127.0.0.1 --proxy-domain=portal.example.com
./portal run --bind=127.0.0.1 --proxy-domain=portal.example.com
```

**修改域名**　在已升级的主机上使用 `sudo /usr/local/bin/portal configure --proxy-domain=portal.example.com,ops.example.com` 替换整个列表。留空 `--proxy-domain=` 关闭域名入口。省略该参数保留受管设置。最多 64 个完整 DNS 域名，总长度不超过 4096 字节，国际化域名先转为 ASCII。按名称匹配，不支持通配符、IP、路径或自定义端口。

### Nginx 示例

用平台控制台核对 `sudo /usr/local/bin/portal cert` 的指纹后，导出公共证书供代理验证上游。独立运行时改用该实例的 `./portal cert --pem`。仅复制公开证书，保留主密钥和数据库原有权限。

```sh
sudo /usr/local/bin/portal cert --pem | sudo tee /etc/nginx/portal-upstream.crt >/dev/null
```

将以下配置放在 Nginx 的 `http` 块中，替换域名、外部证书路径和管理网段。保留浏览器的 Host、Origin 和 WebSocket 子协议。参考 Nginx 的 [WebSocket 转发](https://nginx.org/en/docs/http/websocket.html)和[上游证书验证](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)说明。

```nginx
map $http_upgrade $portal_connection {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name portal.example.com;
    ssl_certificate     /etc/nginx/portal.example.com/fullchain.pem;
    ssl_certificate_key /etc/nginx/portal.example.com/privkey.pem;
    if ($host != portal.example.com) { return 421; }

    allow 10.60.0.0/16;
    deny all;
    client_max_body_size 512m;

    location / {
        proxy_pass https://127.0.0.1:11888;
        proxy_ssl_protocols TLSv1.3;
        proxy_ssl_name localhost;
        proxy_ssl_server_name on;
        proxy_ssl_trusted_certificate /etc/nginx/portal-upstream.crt;
        proxy_ssl_verify on;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $portal_connection;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }
}
```

执行 `sudo nginx -t`，检查通过后重载 Nginx。访问 `https://portal.example.com/`，核对浏览器的域名证书。登录后在「平台设置」确认域名并运行「检测连接」，应完成三次 WSS 收发。Portal 的自签名证书续签或更换时，需要重新核验、导出上游证书并重载代理。若返回 502，请先检查回源协议、证书与监听状态。

**来源限制**　只有源地址和目标地址均为 `127.0.0.1` 的连接可以使用代理域名。启用后，这条路径独立于直连的 `--web-cidr`。同机其他进程也能向回环端口发送带该域名的请求，仍须通过登录和授权。应在代理处限制管理来源，避免记录 Cookie、请求体或 WebSocket 子协议。Portal 忽略转发头，审计来源和按 IP 限流均按代理地址计算。

## 证书与信任建立

1. 用受信的平台本机控制台或已验证的管理连接执行 `sudo /usr/local/bin/portal cert`。记录 64 位十六进制 SHA-256 证书指纹。浏览器中访问 `https://10.60.0.10:11888/` 或 `https://[IPv6地址]:11888/`。不要输入账号信息，先核对证书详情中的指纹和访问地址。按组织规定分发、信任已核验的叶证书。浏览器对自签名叶证书持久信任及 WSS 的支持各异，必要时使用受管证书策略。
2. 生成的 ECDSA 自签名证书有效期一年，包括 localhost、回环、本机符合条件的接口地址和主机名，以及 `--san` 指定的附加名称。证书对网络可见，其中的主机名和内网地址也可能被看到。证书私钥只存入加密记录。普通重启沿用现有证书。运行中每 12 小时检查一次，启动时也会检查。剩余有效期不超过 14 天时重新签发，更换指纹。
3. IP 变化后核对现有证书的覆盖地址。需要提前换证或改动附加地址时，安排停机，`--san` 列出所有仍需保留的附加地址。若更换监听 IP，还要修改 `--bind`。通知所有管理人员重新独立核对和更新信任。

```sh
sudo /usr/local/bin/portal stop
sudo /usr/local/bin/portal cert --renew --san=10.60.0.10,portal.internal
sudo /usr/local/bin/portal start
```

## 服务管理和卸载

在已安装的程序上不带参数等同 `status`。使用下载的其他副本执行本地维护时需加 `--system`，例如 `sudo ./portal cert --system`。服务生命周期命令本身总是操作受管实例。不要把它们指向生产机上的其他应用。

```sh
sudo /usr/local/bin/portal status
sudo /usr/local/bin/portal stop
sudo /usr/local/bin/portal start
sudo /usr/local/bin/portal restart
sudo journalctl -u portal.service --since today --no-pager
```

- **变更前**　保存受管网络参数、证书指纹和外部审计检查点。先[离线备份并校验](RECOVERY.md)。明确维护窗口。停止、升级或重启会中断管理会话、传输和所有 SSH 终端。
- **升级**　校验新下载程序，放在受管路径以外，用新程序执行 `sudo ./portal-new upgrade`。**不要直接覆盖正在安装的文件**。升级会检查受管文件、停服校验数据并更新程序，保留未指定的网络配置和原来的运行或停止状态。
- **修改配置**　例如 `sudo /usr/local/bin/portal configure --web-cidr=10.60.0.0/16`。修改后检查实际管理网连通性。显式传空值会恢复对应的默认值，域名入口默认关闭。
- **回退**　升级或配置变更失败会尝试恢复旧版。保留最近一次受管变更前的程序与网络设置，可执行 `sudo /usr/local/bin/portal rollback`。若提示中断，按错误提示用受信副本执行 `sudo ./portal rollback`。回退不还原数据库、主密钥或证书。出现未知散列、记录损坏等情况应保留现场、核对备份，避免强制覆盖。
- **卸载**　执行 `sudo /usr/local/bin/portal uninstall`。命令核对安装记录后停用服务，移除受管程序、主单元、安装记录与受管回退文件，保留数据库、证书、主密钥和管理员自定义文件。无远程卸载或清除密钥接口。销毁旧主机时，按组织的退役程序另外处置数据和备份。
- **重装**　用下载副本重新执行 `sudo ./portal install` 并重新指定 `--bind`、`--proxy-domain`、`--web-cidr` 和 `--ssh-cidr`。沿用保留数据时不要传 `--admin` 或 `--password-stdin`。若首次安装因监听地址等原因未启动，排除原因后也应先核对是否已初始化。

## 独立运行

以下示例在专用用户自己的目录中分开管理状态和密钥。新目录和密钥会按需创建。密钥目录和状态目录须私有。将状态放在非共享的本地文件系统上，不要同时从多个进程打开同一数据库。

```sh
./portal init --data-dir="$HOME/portal-state" --key-file="$HOME/portal-secrets/master.key"
./portal serve --data-dir="$HOME/portal-state" --key-file="$HOME/portal-secrets/master.key" \
  --bind=127.0.0.1 --ssh-cidr=10.80.2.0/24
```

`run` 合并上述两步，已有实例只启动。独立运行时每次启动都要传相同的路径、监听及网段参数。`install` 不会迁移当前目录的独立实例。需要迁移时，请按[恢复到新主机](RECOVERY.md#从快照恢复到空目录)操作。

## 核验 HTTPS 入口

`portal status` 检查 systemd 服务状态。`portal health` 通过固定端口 11888 实际连接一次登录页和匿名会话接口。两者都可在线使用。检查不会带密码或 Cookie，不读取主密钥，不接触节点，也不会尝试管理员登录。需要准确的系统时钟。

```sh
sudo /usr/local/bin/portal health
sudo /usr/local/bin/portal health --ip=10.60.0.10 --json
./portal health --data-dir=/srv/portal/state --ip=::1
```

默认检查 127.0.0.1 的直连入口。若 `--web-cidr` 排除了本机回环，改用获准的 IP 或从获准的管理机检查。代理域名需要通过浏览器单独检查。先从可信的平台控制台或已验证的管理连接导出**公共**证书，在管理机核对 SHA-256 指纹后使用同一份 Portal 程序。无需把数据库或主密钥复制到管理机。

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
