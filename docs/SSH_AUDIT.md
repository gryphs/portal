# Portal 内部 SSH 操作审查

2026-12-29 · 基线 `39cbdac` · 覆盖后台采集、工具 API、功能界面、SFTP 和 Web SSH 终端。按节点实际影响区分读写。只读查询也可能产生登录记录、文件访问时间变化或 I/O 负载。

**15 类固定脚本中，11 类读、4 类写。未发现用户输入或节点返回值被直接拼入 shell 源码，也未发现参数注入额外选项的路径。** 首要风险是合法操作可能改变未确认的权限或规则范围。交互终端可按 SSH 账号权限执行任意命令，单独评估。

## 优先处理的风险

| 优先级与操作 | 已核实的行为与可能影响 | 建议 |
| --- | --- | --- |
| 高 · [文件权限](../internal/linux/files.go#L359) | [权限框](../web/src/operations/files/Actions.tsx#L33)只提交三位八进制值。临时目录原为 `1750`，提交 `770` 后实得 `0770`，丢失[限制删除的 sticky 位](https://man7.org/linux/man-pages/man2/chmod.2.html)。共享目录中有写权限的用户可能因此删除他人文件。 | 先拒绝修改带 sticky、setuid 或 setgid 位的对象。若需支持，单独确认特殊位的变化。 |
| 高 · [UFW 规则](../internal/linux/firewall.go#L100) | 解析会移除 `(v6)` 并去重。实测同端口、同策略的通配规则无论单栈、双栈均显示一行“所有地址”，[删除确认](../web/src/operations/Firewall.tsx#L78)和替身收到的参数都不区分。启用 IPv6 时，[通用删除可同时移除两族规则](https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html)，可能中断业务或扩大开放范围。 | 保留地址族，预览受影响规则。无法精确对应时只读，双栈变更须明确确认。 |
| 高 · [firewalld 回滚](../internal/linux/firewall.go#L281) | 预检后若其他人已完成同一变更，[工具仍可能返回成功](https://firewalld.org/documentation/man-pages/firewall-cmd.html)。模拟新增、移除时，即使运行时未实际改动，持久化失败后脚本仍发出反向命令，可能撤销他人的变更。 | 无法确定本次实际改动时停止自动回滚。回读运行时和永久状态，分别报告差异。 |
| 中 · [Fail2Ban 参数](../web/src/operations/Security.tsx#L56) | 当前值不在选项中时预选第一项。实测“永久”预选 10 分钟，4 次预选 3 次。弹窗不自动写入，但可直接提交，后端也未核对参数旧值。 | 显示原值，主动选择新值后才能提交。写前核对旧值，变化则重新确认。 |
| 中 · [路径显示](../web/src/operations/operations.css#L8) | 浏览器实测，[编辑保存](../web/src/operations/files/Editor.tsx#L77)和[路径填入](../web/src/terminal/SftpPanel.tsx#L52)的确认框都把连续两个空格显示成一个，实际路径保留两个。用户可能确认了另一个文件。 | 在列表和确认框保留空格，标出首尾空白，给出可核对的完整路径。 |
| 中 · [挂载点解析](../internal/linux/metrics.go#L192) | 模拟 `df` 输出中，单空格与双空格的两个挂载点被合并。[分析按钮](../web/src/operations/Disk.tsx#L174)会预填失真的路径，仍需用户启动扫描。 | 保留路径原文，解析有歧义时禁用跳转。 |

### 依赖节点配置和时序的风险

- **服务联动。** [服务检查](../internal/linux/services.go#L157)核对主名、别名和加载状态。启动脚本、依赖及 [Conflicts=、Also=](https://man7.org/linux/man-pages/man5/systemd.unit.5.html) 仍可能影响其他服务的运行或自启状态。关键节点宜限定可管理的服务及动作，确认前列出联动影响。
- **路径变化。** [写前检查](../internal/linux/files.go#L271)与改权、移动、删除、最终替换分开发送。外部进程可在其间改动路径，元数据版本也无法唯一标识文件。限制账号可写目录，避免在不可信用户可改名的目录中执行高权限操作。
- **结果不确定。** 超时、断线或末次审计失败时，节点可能已经完成写入。[执行层](../internal/api/modules.go#L34)不自动重放。建议单列“结果待核实”，先回读目标再决定是否重试，防火墙变更前保留备用管理通道。

## 固定命令清单

[固定脚本](../internal/linux/command.go#L138)由 `exec /bin/sh -c` 执行。[参数](../internal/linux/command.go#L163)每项 ≤4096 字节，禁 NUL、CR、LF。用 `IFS= read -r` 逐行读标准输入，缺行退出。参数加引号，禁通配展开，无 `eval` 或 `sudo`。固定 PATH 和语言，仍须信任[远端登录环境](https://man.openbsd.org/sshd.8)。

以下列出主要命令和分支，完整参数见各行源码。大写占位符表示变量。

### 读 · 后台与工具查询

| 入口 | 远端命令 | 变量与剩余风险 |
| --- | --- | --- |
| [采集与刷新](../internal/linux/metrics.go#L19) | `read`、`cat`、`grep`，`uname -n/-r/-m`，`df -Plk -x tmpfs -x devtmpfs -x squashfs` 或 `df -Pk`，`sleep 0.25` | 模式 initial、delta、fast 和校验过的启动 ID。按文本读 /proc、os-release。df 回退可能受网络挂载阻塞。 |
| [服务列表](../internal/linux/services.go#L47) | `systemctl list-units`、`list-unit-files`，限 service | 无外部参数。暴露服务清单，缓存 2 秒。 |
| [服务详情](../internal/linux/unit.go#L11) | `systemctl show -p … -- UNIT` | 限 .service 名，拒绝选项、通配符、空模板。不取环境和启动命令，缓存 1 秒。 |
| [进程列表](../internal/linux/services.go#L182) | `ps -eo …,comm= --sort=-pcpu` 接 `head -n 2000` | 无外部参数，不取命令行。名称可变，列表截断，缓存 1 秒。 |
| [进程详情](../internal/linux/process.go#L14) | `cat`、`awk` 读 /proc 下的 stat、status、io、cgroup 等，`getconf CLK_TCK` | PID 限正整数，stat 后缀只分字段。前后核对启动时间，首次点开前仍可能复用 PID。 |
| [系统及认证日志](../internal/linux/logs.go#L40) | `tail -n N -- FILE`，限 /var/log 下 syslog、messages、auth.log、secure | 来源枚举，1–1000 行。会跟随符号链接，日志可能含凭据。 |
| [日志与内核](../internal/linux/logs.go#L27) | `journalctl -q --no-pager --output=json --output-fields=… -n N -p P --since W`，可选 `-k` 或 `-u UNIT` | 1–1000 行，优先级 0–7，时间窗 15m/1h/6h/24h/7d，受限服务名。关键词筛选和导出在浏览器，须防泄露。 |
| [目录占用](../internal/linux/disk.go#L18) | `du -x -B1 --max-depth=1 --null -- PATH` | 绝对路径，排除 /proc、/sys、/dev 子树，核对物理路径。显示一层仍需遍历子树。 |
| [大文件](../internal/linux/disk.go#L37) | `find PATH -xdev -type f -size +Bc -printf …` | 路径同上。1–1048576 MiB 换算为字节减一。按逻辑大小统计，可能遍历[同设备绑定挂载](https://man7.org/linux/man-pages/man1/find.1.html)。 |
| [安全巡检](../internal/linux/security.go#L44) | `sshd -T` 接 `grep`，`fail2ban-client status/get` 查 sshd，`ss -H -lntu`，`who` 接 `head -n 50`，`getenforce` 或 `cat` | 查 SSH_CONNECTION 来源、封禁、登录、监听和安全模块。全局配置不含特定 Match 条件，子命令失败可能显示为空。 |
| [防火墙状态](../internal/linux/firewall.go#L38) | `firewall-cmd` 的 `--state`、`--get-default-zone`、`--list-ports`、`--list-all`，或 `ufw status verbose`、`nft list ruleset`、`iptables-save` | 从 SSH_CONNECTION 取实际端口。默认区查运行时及永久端口，视图有限，规则敏感。nftables 和 iptables 只读。 |

扫描用 `timeout -k 3 55`、`nice -n 15` 和可选的 `ionice -c 3 -p $$` 限时降优先级，仍可能有高 I/O 或结果不全。

### 写 · 服务、安全与防火墙

| 入口 | 远端命令 | 允许的变量与影响 |
| --- | --- | --- |
| [服务管理](../internal/linux/services.go#L137) | `systemctl --no-ask-password --no-pager ACTION -- UNIT` | start、stop、restart、reload 改运行状态，enable、disable 改自启链接。锁定的系统及防火墙单元禁改，受保护的 SSH 等仍可启动和启用。 |
| [Fail2Ban](../internal/linux/security.go#L187) | `fail2ban-client set sshd ACTION VALUE` | banip、unbanip 限单个规范 IP。封禁保护当前 Web 和 SSH 来源，未覆盖其他管理路径。运行时 bantime 限 600/1800/3600/21600/86400 秒，maxretry 限 3/5/8/10 次。 |
| [UFW](../internal/linux/firewall.go#L266) | `ufw [delete] POLICY PORT/PROTO` 或 `… POLICY from SRC to any port PORT proto PROTO` | allow、deny，显式全部来源或规范 IP、网段。先做 `--dry-run`，仅检查退出码。实际修改生效规则和持久配置。 |
| [firewalld](../internal/linux/firewall.go#L281) | `firewall-cmd [--permanent] --zone=ZONE --add-port=PORT/PROTO` 或 `--remove-port` | 默认区名限字符和长度，只管理不限来源的放行端口。按预检差异先改运行时，再改永久配置，失败可能反向操作。 |

[防火墙](../internal/linux/firewall.go#L322)校验后端、状态和版本，限 TCP/UDP 1–65535。保护 TCP 22、11888、配置及实测 SSH 端口，实测未知则拒写。

## 连接、文件与终端

### 登记和调度

- **连接验证，无远程命令。** 管理员[探测指纹](../internal/remote/dial.go#L115)在认证前停止。新增或换凭据时先核对指纹再登录，可能增加失败计数。[地址、端口和用户名](../internal/remote/target.go#L38)经校验后按策略直连解析出的 IP。默认可达内网和公网单播地址。建议限制网段、独立核实指纹，慎用默认的 root。[指纹命令](../web/src/nodes/HostForm.tsx#L133) `ssh-keygen -lf /etc/ssh/KEY -E sha256` 仅供复制，文件名查固定表，通配回退可能匹配多把公钥。
- **后台只读。** [轮询与刷新](../internal/monitor/monitor.go#L149)共用采样脚本。历史、告警计算、布局和命令收藏本身不发命令。本机安装不经 SSH。
- **工具授权。** [API](../internal/api/server.go#L228)校验会话、节点范围和操作权，观察员不能调用工具或终端。写入另需近期认证、CSRF、节点版本、单次授权和审计。固定写命令在[同一 SSH 连接](../internal/remote/exec.go#L54)上实时预检并重验结果，不用读缓存。节点 ID 写锁不涵盖其他登记项、终端或外部进程。

### SFTP · 文件管理与终端侧栏

[文件操作](../internal/remote/sftp.go#L65)使用协议字段，不解释 shell 元字符。限规范绝对路径，禁控制符及双向控制符。除列目录外排除 /proc、/sys、/dev 子树。写前用 REALPATH 核对非根父目录。/etc 等只保护目录本身，子文件仍可按账号权限读写。

| 读写与入口 | 协议动作 | 变量与剩余风险 |
| --- | --- | --- |
| 读 · [列目录、读文本、下载](../internal/linux/files.go#L105)、[校验](../internal/linux/verification.go#L32) | `OPENDIR/READDIR`，`LSTAT/OPEN/FSTAT/READ` | 目录至多 1 万项。内容限普通文件，文本 1 MiB，传输 512 MiB。末级链接被拒，父目录别名仍可改变读取范围。敏感内容和摘要需按权限处理。 |
| 写 · [建目录、改权](../internal/linux/files.go#L314) | `MKDIR` 后 `SETSTAT` 设 0700，改权按路径设三位模式 | 创建与改权分两步，初始权限取决于服务器。改权拒绝链接，但未保护特殊位。 |
| 写 · [新建、上传、编辑](../internal/linux/files.go#L407) | 同目录排他 `OPEN`，`FSETSTAT` 设 0600 后 `WRITE`，可用时同步，`RENAME` 发布 | 新建不覆盖，上传回读校验。仅编辑用 POSIX 替换，复核旧版本与摘要，恢复属主和普通权限。ACL、扩展属性、硬链接关系可能变化，断线可能残留临时文件。 |
| 写 · [移动、删除](../internal/linux/files.go#L348) | `RENAME`、`REMOVE/RMDIR` | 核对原路径版本，移动要求目标不存在。只删文件、链接本身或空目录，无递归，无法撤销。 |
| 源读、目标写 · [跨节点复制](../internal/api/relay.go#L34) | 两端 SFTP 经平台流式中继，目标只新建 | 绑定双方权限、节点版本、路径和源版本，[回读核验](../internal/linux/relay.go#L25)目标摘要。误选合法目标仍可外传数据，批量任务可能部分成功。 |

### Web SSH · 可读可写

- [新建终端](../internal/api/terminal.go#L111)用一次性票据绑定会话、节点和版本，独立连接申请 PTY 和 shell。键盘、组合键和粘贴直接输入，窗口变化走 `window-change`。启用保护后可在 [45 秒内续接](../internal/api/resume.go#L20)原会话，不重放输入。关闭或强制断开可能中断任务。平台记录会话事件，不逐条审计命令。
- [12 条内置文本](../web/src/terminal/commandText.ts#L12)中，查询类为 `uname -a`、`uptime`、`timedatectl status`、`free -h`、`pwd`、`ls -lah`、`df -hT`、`lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS`、`systemctl --failed --no-pager`、`journalctl -p err -n 50 --no-pager`、`journalctl --disk-usage`。另有 [`top`](https://man7.org/linux/man-pages/man1/top.1.html)，交互中可按权限发信号或调整优先级。
- 内置命令、[个人命令](../web/src/terminal/TerminalPane.tsx#L283)和[多终端填入](../web/src/terminal/MultiFill.tsx#L72)只发单行，不附回车。多终端最多 8 个，可能部分完成。路径或 `cd -- '路径'` 的单引号转义仅适用于引号外的 POSIX 提示符，复制原路径不带转义。已有输入、别名和前台程序可改变含义，[确认粘贴](../web/src/terminal/TerminalPane.tsx#L109)的换行可能立即执行。[OSC 7](../web/src/terminal/engine.ts#L138)仅提供目录提示，OSC 52 已拦截。

### 验证范围

Go 五包竞态测试、15 类脚本的内外层 sh 与 Bash 语法检查、类型检查、构建、单文件校验和两轮 Chromium 联调通过。专项验证使用临时目录、模拟 SSH/SFTP 端和命令替身。未连接生产节点，未修改实际防火墙、封禁策略或应用代码。发行版差异、真实并发和自定义服务的影响仍取决于节点环境。
