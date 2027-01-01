# Portal 内部 SSH 操作审查

初次审查基线为 `39cbdac`，原始报告保留在提交 `c78bd63`。下文记录整改后的行为，覆盖后台采集、工具 API、功能界面、SFTP 和 Web SSH。简版见[审查摘要](SSH_AUDIT_SUMMARY.md)。

**17 类固定脚本中，13 类读、4 类写。** 读写按节点实际影响划分，与 HTTP 方法无关。登录与节点权限检查通过后，读操作直接执行。所有内部写操作都按危险操作处理，展示节点、账号、影响和可展开的执行内容，用户点击一次即可确认，无需再次输入密码、动态口令或文件名。读取也可能产生登录记录、文件访问时间变化或 I/O 负载。

## 审查问题与处理结果

| 原优先级 | 基线观察 | 当前行为 |
| --- | --- | --- |
| 高 · [文件权限](../internal/linux/files.go) | 目录 1750 改为 770 后，原先的 [sticky 位](https://man7.org/linux/man-pages/man2/chmod.2.html)丢失。 | 列出特殊位。前后端均阻止对带 sticky、setuid、setgid 的对象在线改权或替换内容。新建目录单独保留继承的 setgid。 |
| 高 · [UFW](../internal/linux/firewall.go) | 通配规则合并两族，无法辨别[通用删除的实际范围](https://manpages.debian.org/bookworm/ufw/ufw.8.en.html)。 | 分列 IPv4 和 IPv6。通配仅允许配置与行数一致的单 IPv4 或完整双栈，双栈按钮明确两族。注释、重复、歧义或复杂规则重叠时限制变更。 |
| 高 · [firewalld](../internal/linux/firewall.go) | [成功退出](https://firewalld.org/documentation/man-pages/firewall-cmd.html)不能证明本次实际改动，旧脚本的反向命令可能撤销他人的变更。 | 按差异写入，禁止自动回滚。回读运行时和永久状态，区分部分生效和结果待核实。保护两套配置的端口段。 |
| 中 · [Fail2Ban](../web/src/operations/Security.tsx) | 永久或 4 次等旧值被预选成其他值。 | 展示旧值，不预选新值。复核旧值后才执行。封禁列表损坏、重复或计数矛盾时禁用封禁与解封。 |
| 中 · [路径展示](../web/src/ui.tsx) | 浏览器折叠连续空格，确认文本和实际路径不一致。 | 保留路径空格，标出每段首尾空白。限制不可见控制符。文件列表、写入确认、传输和终端路径填入使用同一展示组件。 |
| 中 · [挂载点](../internal/linux/metrics.go) | `df` 中单空格与双空格路径被合并。 | 原样解析，路径不明确时禁用分析。扫描进入物理目录后仅读取相对结果。 |

## 写入接口约定

1. 客户端按原有规则携带有效会话、同源信息、`X-Portal-Session`、`X-Portal-CSRF` 和当前 `X-Portal-Revision`。对 `/api/hosts/{host}/` 下的 `services`、`security/jail`、`firewall`、`files`、`files/relay`，先将同一 JSON 请求 POST 到相应路径末尾加 `/preview` 的只读接口。Fail2Ban 参数修改须传字符串 `expected`，UFW 通配来源须明确 `family` 为 `ipv4` 或 `dual`。
2. [预览](../internal/api/preview.go)给出拟提交的 `access=write`、节点、操作字段、影响、命令、到期时间和确认值。界面可展开 SSH 的实际预检、写入、回读脚本和标准输入。SFTP 只展示协议动作，随机名称用占位符，省略文件正文。预览本身没有远端写权限。
3. 用户确认后向原路径 POST 同一操作，在 `X-Portal-Confirmation` 中传入 `confirmations[0]`。取消不提交。服务状态或依赖、节点版本、作用范围等变化会使原操作无法继续。每次确认只能使用一次，默认 3 分钟，上传及跨节点复制为 10 分钟。过期或失效须重新预览。此过程不会延长近期身份验证窗口。
4. 上传使用 `files/upload/preview`，JSON 为 `{"items":[{"path":"/目标路径","size":123,"digest":"文件的 SHA-256 小写十六进制值"}]}`。最多 25 项，路径不可重复。一次确认清单，按顺序为每个文件分别取一个确认值。实际 POST 到 `files/upload?path=...`，必需匹配的 Content-Length、`application/octet-stream` 和 `X-Portal-SHA256`。跨节点复制绑定来源版本、双方路径以及两个节点的身份和版本。
5. 普通写入成功返回 HTTP 204。上传还须收到与本地一致的 `X-Portal-SHA256`。跨节点复制返回 HTTP 200 的进度流，收到 `phase=done` 和有效摘要才表示完成。缺少预期回执时需核对节点，不能直接重发。
6. [一次性确认记录](../internal/api/approval.go)仅在内存保存，按随机值摘要索引，绑定会话、客户端 IP 和具体操作。未确认、改参、跨会话、过期或重放的写入会被拒绝。旧客户端直接写入会失败。自定义客户端需自行展示给操作者并收集确认，服务端只能核对预览与提交的一致性。请勿记录确认值。

## 依赖节点配置和时序的风险

- **服务联动。** [服务检查](../internal/linux/services.go)核对主名、别名、加载状态和已知直接关系。拒绝通过直接冲突、停止传播或重载传播影响受保护服务的操作。也会拦截直接拉起已知电源、救援或防火墙单元的启动和重启。服务脚本、间接依赖及 [Also= 等配置](https://man7.org/linux/man-pages/man5/systemd.unit.5.html) 仍可能影响其他单元。
- **路径变化。** [写前检查](../internal/linux/files.go)与目录改权、移动、删除、最终替换分开发送。外部进程可在其间改动路径，元数据版本也无法唯一标识文件。限制账号可写目录，避免在不可信用户可改名的目录中执行高权限操作。
- **结果不确定。** 已发起写入后超时、断线或末次审计失败时，节点可能已经完成写入。[执行层](../internal/api/modules.go)区分部分生效和结果待核实，不自动重放。先回读目标再决定是否重试，防火墙变更前保留备用管理通道。

## 固定命令清单

[固定脚本](../internal/linux/command.go)由 `exec /bin/sh -c` 执行。[参数](../internal/linux/command.go)每项 ≤4096 字节，禁 NUL、CR、LF。用 `IFS= read -r` 逐行读标准输入，缺行退出。参数加引号，禁通配展开，无 `eval` 或 `sudo`。固定 PATH 和语言，仍须信任[远端登录环境](https://man.openbsd.org/sshd.8)。

以下列出主要命令和分支，完整参数见各行源码。大写占位符表示变量。

### 读 · 后台与工具查询

| 入口 | 远端命令 | 变量与剩余风险 |
| --- | --- | --- |
| [采集与刷新](../internal/linux/metrics.go) | `read`、`cat`、`grep`，`uname -n/-r/-m`，`df -Plk -x tmpfs -x devtmpfs -x squashfs` 或 `df -Plk`，`sleep 0.25` | 模式 initial、delta、fast 和校验过的启动 ID。按文本读 /proc、os-release。保留挂载路径原文，重复或转义不明时禁用跳转。 |
| [服务列表](../internal/linux/services.go) | `systemctl list-units`、`list-unit-files`，限 service | 无外部参数。暴露服务清单，缓存 2 秒。 |
| [服务详情](../internal/linux/unit.go) | `systemctl show -p … -- UNIT` | 限 .service 名，拒绝选项、通配符、空模板。不取环境和启动命令，缓存 1 秒。 |
| [进程列表](../internal/linux/services.go) | `ps -eo …,comm= --sort=-pcpu` 接 `head -n 2000` | 无外部参数，不取命令行。名称可变，列表截断，缓存 1 秒。 |
| [进程详情](../internal/linux/process.go) | `cat`、`awk` 读 /proc 下的 stat、status、io、cgroup 等，`getconf CLK_TCK` | PID 限正整数，stat 后缀只分字段。前后核对启动时间，首次点开前仍可能复用 PID。 |
| [网络拓扑](../internal/linux/network.sh) | `ss`、`netstat`、procfs、`ip`、`conntrack`、`lsns`、`nsenter -n`、`nft`、`iptables-save`、`ip6tables-save`、`ipset save`、UFW 和 firewalld 运行查询 | 无调用方参数。按 lsns 的数字 PID 读取网络命名空间。进程名、PID、接口、地址及规则依据可能敏感。浏览器只接收流量汇总，不返回远端对端清单或原始规则。 |
| [系统及认证日志](../internal/linux/logs.go) | `tail -n N -- FILE`，限 /var/log 下 syslog、messages、auth.log、secure | 来源枚举，1–1000 行。进入并核对物理目录，拒绝链接文件，只选普通文件。日志可能含凭据。 |
| [日志与内核](../internal/linux/logs.go) | `journalctl -q --no-pager --output=json --output-fields=… -n N -p P --since W`，可选 `-k` 或 `-u UNIT` | 1–1000 行，优先级 0–7，时间窗 15m/1h/6h/24h/7d，受限服务名。关键词筛选和导出在浏览器，须防泄露。 |
| [目录占用](../internal/linux/disk.go) | `du -x -B1 --max-depth=1 --null -- .` | 进入并核对指定绝对路径，排除 /proc、/sys、/dev 作为起点。显示一层仍需遍历子树。 |
| [大文件](../internal/linux/disk.go) | `find . -xdev -type f -size +Bc -printf …` | 路径同上。1–1048576 MiB 换算为字节减一。按逻辑大小统计，可能遍历[同设备绑定挂载](https://man7.org/linux/man-pages/man1/find.1.html)。 |
| [主动安全探测](../internal/linux/probe.sh) | date、journalctl 或 tail、sshd -T、systemctl、ps、getconf、stat、awk、ss，读取可见的 procfs、账号组和部分启动文件 | 无外部参数。按节点时间回看 15 分钟。仅回传筛选字段和计数，失败用户名、口令字段、命令行和脚本内容不回传。限制 2 MiB、18 秒。服务器仍能伪造结果。 |
| [防护工具](../internal/linux/security.go) | `sshd -T` 成功后用 `grep` 选取指定项，`fail2ban-client status/get` 查 sshd，`ss -H -lntu`，`who` 接 `head -n 50`，`getenforce` 或 `cat` | 查 SSH_CONNECTION 来源、封禁、登录、监听和安全模块。全局配置不含特定 Match 条件。监听列表读取失败标为未知。 |
| [防火墙状态](../internal/linux/firewall.go) | `firewall-cmd` 的 `--state`、`--get-default-zone`、`--list-ports`、`--list-all`，或 `ufw status verbose` 与 `awk` 读取 `/etc/default/ufw` 中的 IPV6 设置、`nft list ruleset`、`iptables-save` | 从 SSH_CONNECTION 取实际端口。默认区查运行时及永久端口，视图有限，规则敏感。nftables 和 iptables 只读。 |

扫描用 `timeout -k 3 55`、`nice -n 15` 和可选的 `ionice -c 3 -p $$` 限时降优先级，仍可能有高 I/O 或结果不全。

### 写 · 服务、安全与防火墙

| 入口 | 远端命令 | 允许的变量与影响 |
| --- | --- | --- |
| [服务管理](../internal/linux/services.go) | `systemctl --no-ask-password --no-pager ACTION -- UNIT` | start、stop、restart、reload 改运行状态，enable、disable 改自启链接。锁定的系统及防火墙单元禁改，受保护的 SSH 等仅允许启动和启用。复核主名、别名、状态和直接关系。 |
| [Fail2Ban](../internal/linux/security.go) | `fail2ban-client set sshd ACTION VALUE` | banip、unbanip 限单个规范 IP。封禁保护当前 Web 和 SSH 来源，未覆盖其他管理路径。参数写入前用 `get` 再次核对旧值。运行时 bantime 限 600/1800/3600/21600/86400 秒，maxretry 限 3/5/8/10 次。 |
| [UFW](../internal/linux/firewall.go) | `ufw [delete] POLICY PORT/PROTO` 或 `… POLICY from SRC to any port PORT proto PROTO` | allow、deny，显式全部来源或规范 IP、网段。先做 `--dry-run`，通配来源再核对地址族，写后检查活动规则。无法判定范围时拒绝。 |
| [firewalld](../internal/linux/firewall.go) | `firewall-cmd [--permanent] --zone=ZONE --add-port=PORT/PROTO` 或 `--remove-port` | 默认区名限字符和长度，只管理不限来源的放行端口。按预检差异先改运行时，再改永久配置，回读两套状态并报告差异。无自动反向操作。 |

[防火墙](../internal/linux/firewall.go)校验后端、状态和版本，限 TCP/UDP 1–65535。保护 TCP 22、11888、配置及实测 SSH 端口，实测未知则拒写。

## 连接、文件与终端

### 登记和调度

- **连接验证，无远程命令。** 管理员[探测指纹](../internal/remote/dial.go)在认证前停止。新增或换凭据时先核对指纹再登录，可能增加失败计数。[地址、端口和用户名](../internal/remote/target.go)经校验后按策略直连解析出的 IP。默认可达内网和公网单播地址。建议限制网段、独立核实指纹，慎用默认的 root。[只读指纹命令](../web/src/nodes/HostForm.tsx) `ssh-keygen -lf /etc/ssh/KEY -E sha256` 仅供复制。公钥文件名来自固定表，未知类型不提供通配命令。自定义路径请从可信控制台核实。
- **后台只读。** [轮询与刷新](../internal/monitor/monitor.go)共用指标脚本。[安全探测](../internal/monitor/security.go)在节点上线后每 2 分钟调度独立的固定脚本，手动新任务间隔至少 15 秒。读取报告不会重新发出命令。历史、告警计算、布局和命令收藏本身不发命令。本机安装不经 SSH。
- **工具授权。** [API](../internal/api/server.go)校验会话、节点范围和操作权，观察员不能调用工具或终端。写入另需 CSRF、节点版本、一次性确认和审计。固定写命令在[同一 SSH 连接](../internal/remote/exec.go)上实时预检并重验结果，不用读缓存。节点 ID 写锁不涵盖其他登记项、终端或外部进程。

### SFTP · 文件管理与终端侧栏

[文件操作](../internal/remote/sftp.go)使用协议字段，不解释 shell 元字符。限规范绝对路径，拒绝控制符、行分隔符、替换字符及除 ZWNJ、ZWJ 外的格式控制符。除列目录外排除 /proc、/sys、/dev 子树。读文件内容及写入前用 REALPATH 核对非根父目录。/etc 等只保护目录本身，子文件仍可按账号权限读写。

| 读写与入口 | 协议动作 | 变量与剩余风险 |
| --- | --- | --- |
| 读 · [列目录、读文本、下载](../internal/linux/files.go)、[校验](../internal/linux/verification.go) | `OPENDIR/READDIR`，`LSTAT/OPEN/FSTAT/READ` | 目录至多 1 万项。内容限普通文件，文本 1 MiB，传输 512 MiB。内容读取拒绝末级链接。列目录可能跟随别名。敏感内容和摘要需按权限处理。 |
| 写 · [建目录、改权](../internal/linux/files.go) | `MKDIR` 后设 0700 并保留继承的 setgid，文件按句柄 `FSETSTAT`，目录按路径 `SETSTAT` | 创建与改权分两步，初始权限取决于服务器。改权拒绝链接和特殊权限位，完成后核对实际权限。文件改权需要可读句柄。 |
| 写 · [新建、上传、编辑](../internal/linux/files.go) | 同目录排他 `OPEN`，`FSETSTAT` 设 0600 并用 `FSTAT` 核对后 `WRITE`，可用时同步，`RENAME` 发布 | 新建不覆盖，上传回读校验。仅编辑用 POSIX 替换，拒绝特殊权限位，复核旧版本与摘要，恢复属主和普通权限。ACL、扩展属性、硬链接关系可能变化，断线可能残留临时文件。 |
| 写 · [移动、删除](../internal/linux/files.go) | `RENAME`、`REMOVE/RMDIR` | 核对原路径版本，移动要求目标不存在。只删文件、链接本身或空目录，无递归，无法撤销。所用库在 REMOVE 失败时还会尝试 RMDIR 和查询状态。 |
| 源读、目标写 · [跨节点复制](../internal/api/relay.go) | 两端 SFTP 经平台流式中继，目标只新建 | 绑定双方权限、节点版本、路径和源版本，[回读核验](../internal/linux/relay.go)目标摘要。误选合法目标仍可外传数据，批量任务可能部分成功。 |

### Web SSH · 可读可写

- [新建终端](../internal/api/terminal.go)用一次性票据绑定会话、节点和版本，独立连接申请 PTY 和 shell。键盘、组合键和粘贴直接输入，窗口变化走 `window-change`。启用保护后可在 [45 秒内续接](../internal/api/resume.go)原会话，不重放输入。关闭或强制断开可能中断任务。平台记录会话事件，不逐条审计命令。
- [12 条内置文本](../web/src/terminal/commandText.ts)中，查询类为 `uname -a`、`uptime`、`timedatectl --no-pager status`、`free -h`、`pwd`、`ls -lah`、`df -hT`、`lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS`、`systemctl --failed --no-pager`、`journalctl -p err -n 50 --no-pager`、`journalctl --disk-usage --no-pager` 和 [批处理模式的 top](https://man7.org/linux/man-pages/man1/top.1.html) `top -b -n 1 | head -n 40`。
- 内置命令、[个人命令](../web/src/terminal/TerminalPane.tsx)和[多终端填入](../web/src/terminal/MultiFill.tsx)只发单行，不附回车。多终端最多 8 个，可能部分完成。路径或 `cd -- '路径'` 的单引号转义仅适用于引号外的 POSIX 提示符，复制原路径不带转义。已有输入、别名和前台程序可改变含义，[确认粘贴](../web/src/terminal/TerminalPane.tsx)的换行可能立即执行。[OSC 7](../web/src/terminal/engine.ts)仅提供目录提示，OSC 52 已拦截。

## 验证范围

[固定命令清单测试](../internal/linux/command_test.go)检查读写分类、参数数量、预检声明及内外层 shell 语法。[巡检脚本测试](../internal/linux/probe_test.go)用隔离的日志、账号、进程和服务数据核对字段过滤、读取限制和失败状态。[探测接口测试](../internal/api/security_test.go)检查权限、版本、冷却、审计和历史脱敏。[接口测试](../internal/api/approval_test.go)覆盖单次确认、过期、会话隔离和状态变化。另用测试时钟使有效登录超过 10 分钟，检查查询、刷新、预览及写入路由均不要求重新验证身份。[浏览器流程](../web/tests/console.spec.ts)覆盖取消、窄屏命令展开、文件传输、权限变更及防火墙部分生效。测试使用临时目录、模拟 SSH/SFTP 端和受控工具替身。未连接生产节点，未修改实际防火墙或封禁策略。测试和剩余限制见[迭代记录](CHANGELOG.md)。
