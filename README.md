<p align="center">
  <img src="web/public/portal.svg" width="72" height="72" alt="Portal">
</p>

<h1 align="center">Portal</h1>

<p align="center">
  <strong>在浏览器中管理多台 Linux 服务器</strong><br>
  分屏 SSH · SFTP · 监控告警 · 安全巡检 · 权限审计
</p>

<p align="center">
  <a href="https://github.com/gryphs/portal/releases/tag/v1.4.0"><strong>下载 v1.4.0</strong></a> ·
  <a href="#安装与运行">安装</a> ·
  <a href="docs/PREVIEW.md">截图导览</a> ·
  <a href="#文档索引">手册</a>
</p>

[![Portal 分屏 SSH 工作台，左侧运行 top，右侧查看 Ubuntu 系统、磁盘和服务状态](docs/screenshots/ssh.png)](docs/PREVIEW.md#ssh-工作台)

只需在一台 Linux 平台主机上运行 Portal。浏览器通过 HTTPS 和同源 WSS 访问 Portal，可以用 **IP 直连 `11888`**，也可以通过[本机反向代理](docs/DEPLOYMENT.md#本机反向代理)使用 **HTTPS 域名**。平台通过 SSH 和 SFTP 连接子服务器。子服务器无需安装 Portal。

在工作台中可以同时打开多台主机，拖动标签分屏。排查问题时，切到存储分析查目录占用，打开配置文件对比修改，再回到原来的终端，先前的会话仍在运行。

## 安装与运行

- 本版预编译程序适用于 **Linux x86-64 平台主机**（`uname -m` 显示 `x86_64`）。准备持久存储，校准时钟，确保 TCP 11888 空闲。
- **管理网络**应允许管理员通过内网或 VPN 访问平台，并允许平台访问子服务器各自的 SSH 端口。
- **子服务器**需要已有 SSH 服务和可登录账号。交互终端需要 PTY，文件管理需要 SFTP 子系统。其他功能见[节点适配范围](docs/OPERATIONS.md#节点适配范围)。
- **安装系统服务**需要 root 权限及正在运行的 systemd 247 或更高版本。无 systemd 时使用[前台模式](#本机试用)。

Go 程序内嵌 React 控制台、字体、终端解压和文件校验模块，以及本地数据库引擎。运行平台无需另外安装 Node.js、数据库、Web 服务器、SSH 客户端或容器。**首次运行会创建持久数据和密钥，请保管好它们。**

### 下载与校验

在 [v1.4.0 发布页](https://github.com/gryphs/portal/releases/tag/v1.4.0) 下载 [portal](https://github.com/gryphs/portal/releases/download/v1.4.0/portal) 和 [portal.sha256](https://github.com/gryphs/portal/releases/download/v1.4.0/portal.sha256)，放在同一空目录。也可在已登录 GitHub CLI 的机器上执行以下命令。

```sh
gh release download v1.4.0 \
  --repo gryphs/portal \
  --pattern portal \
  --pattern portal.sha256
```

平台主机无需联网下载。离线部署时，先把两个文件传到平台主机，再在文件所在目录校验。

```sh
sha256sum -c portal.sha256
```

确认显示 `portal: OK`，并通过可信渠道核对预期摘要。校验不符时停止安装。v1.4.0 的 Linux amd64 程序约 21.9 MiB，SHA-256 如下。

```text
96f2498a10b0eeb482283ebac71f2b9da256e149abed7e9b43babce58494860e
```

```sh
chmod 0755 ./portal
./portal version
```

### 已安装实例升级与域名访问

先[备份并校验](docs/RECOVERY.md#备份)，安排维护窗口。升级会中断管理会话、终端和传输。在受管目录外运行刚下载的程序，以下命令保留原监听 IP、网段、代理域名和服务启停状态。

```sh
sudo ./portal upgrade
```

升级后可在「节点工具 → 网络拓扑」查看端口绑定、内外网放行范围、活跃流量和监听进程。判定以节点可读配置为依据，实际可达性还受云安全组、路由器和应用鉴权影响。详见[网络拓扑](docs/OPERATIONS.md#网络拓扑)。从 1.3.1 或更早版本升级时，请刷新登录页。直接调用登录接口的客户端需适配 [Argon2id 计算规则](docs/ARCHITECTURE.md#入口与权限)。

如需在升级时设置域名，可加上 `--proxy-domain=portal.example.com`，请替换为实际域名。Portal 始终监听 `127.0.0.1:11888`。同机代理用域名证书提供 HTTPS 443，保留外部 Host 和 Origin，转发 WebSocket 升级请求，回源到 **`https://127.0.0.1:11888`**。直连网段限制不会筛选代理背后的浏览器，请在代理处限制来源。[查看 Nginx 配置、证书与多域名示例](docs/DEPLOYMENT.md#本机反向代理)

首次安装只需域名入口时，可用 `sudo ./portal install --bind=127.0.0.1 --proxy-domain=portal.example.com`，并按下文设置管理员。若要保留直连，按下文指定管理网 IP 和网段，再加上域名参数。

### 安装为系统服务

**请先替换示例地址和网段**，保留独立的平台主机登录方式。以下配置将管理入口和可连接的 SSH 目标分别限制在指定网段。

- `--bind` 选择平台本机的监听 IP，示例为 `10.60.0.10`。
- `--san` 将浏览器访问的 IP 或域名加入证书。此处与监听地址相同。
- `--web-cidr` 仅允许来自 `10.60.0.0/16` 的客户端连接 HTTPS 和 WSS。
- `--ssh-cidr` 仅允许平台连接 `10.80.2.0/24` 内的 SSH 目标。

```sh
sudo ./portal install \
  --bind=10.60.0.10 \
  --san=10.60.0.10 \
  --web-cidr=10.60.0.0/16 \
  --ssh-cidr=10.80.2.0/24
```

首次安装时，按本机终端提示输入自选的管理员账号名，再设置至少 15 个字符的唯一密码。自动初始化须同时指定 `--admin` 和 `--password-stdin`。安装器部署 `portal.service`，以动态非特权账号运行并启用开机启动。安装完成后检查服务、证书与入口。[自动部署说明](docs/DEPLOYMENT.md#安装-linux-服务)

```sh
sudo /usr/local/bin/portal status
sudo /usr/local/bin/portal cert
sudo /usr/local/bin/portal health \
  --ip=10.60.0.10
```

从管理网访问 `https://10.60.0.10:11888/`，先[核实平台身份](#接入第一台服务器)再登录。如果限制的来源网段不包含平台自身，请从获准的管理机[使用公共证书检查入口](docs/DEPLOYMENT.md#核验-https-入口)。

> **网络默认值**　省略 `--bind` 会监听所有接口，省略 `--web-cidr` 会允许所有可达来源。默认 SSH 目标包含内网单播地址，回环地址需要显式授权。Portal 不会替你修改平台防火墙。请同时限制管理入口和出站范围，详见[网络策略](docs/ACCESS.md#管理网入口和-ssh-目标范围)。

### 本机试用

如果只想先在本机体验，用普通用户在自己的私有目录中运行。首次启动时，按终端提示设置自选的管理员账号名和至少 15 个字符的密码。

```sh
./portal run --bind=127.0.0.1
```

保持进程运行，在第二个终端进入**相同目录**检查证书和入口。

```sh
./portal cert
./portal health
```

访问 `https://127.0.0.1:11888/`，先[核实平台身份](#接入第一台服务器)再登录。按 `Ctrl+C` 停止，再次启动使用相同目录和参数。数据与主密钥默认都在 `.portal/`。服务安装不会自动迁移试用数据。需要保留时请按[备份与恢复](docs/RECOVERY.md)操作。

## 接入第一台服务器

1. **核实平台身份。** 通过代理访问时，确认域名及其 HTTPS 证书受信。直连时，在可信的平台主机控制台执行 `portal cert`，对照浏览器证书的 SHA-256 指纹和访问地址。匹配后按组织策略配置信任，再输入平台密码。换证后重新核验。
2. **保护账号并测试 WSS。** 在「平台设置」绑定 TOTP 验证器，离线保管恢复码。点击「检测连接」，确认双向数据为 `3 / 3`。这一步无需任何 SSH 凭据。[查看诊断截图](docs/PREVIEW.md#终端连接诊断)
3. **登记节点。** 在「节点管理 → 添加节点」填写名称、地址、SSH 端口和远程用户，点击「获取指纹」。通过子服务器的可信控制台运行界面给出的核验命令。若显示 `ssh-ed25519`，可使用下方命令。

   ```sh
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
   ```

4. **核实节点身份。** 将可信控制台输出粘贴到[指纹比对框](docs/PREVIEW.md#核对主机指纹)。确认匹配后再导入 SSH 私钥或输入密码，点击「测试连接并保存」。指纹不一致时先联系节点管理员核实。
5. **打开终端。** 在「SSH 工作台」选择已登记节点，用 `hostname` 和 `whoami` 核对目标与身份。添加另一台后，将标签拖到窗格边缘即可分屏。

平台支持已有的 root 或普通用户登录，不会自动开启 root 远程登录或代输 sudo 密码。**将 root 节点的终端权限授予成员，等同于授予该节点的 root 操作权限。**

## 工作台与节点工具

在已授权节点上，查询、扫描、下载和校验直接执行。**内部 SSH 和 SFTP 写操作只需在预览中点击一次确认**，无需再输入密码、动态口令或文件名。可展开核对执行命令、固定脚本和参数，文件操作展示 SFTP 步骤。交互终端保留原生输入方式。参见[读写清单与确认流程](docs/SSH_AUDIT.md)。

| 模块 | 可以做什么 |
| --- | --- |
| [SSH](docs/TERMINAL.md) | xterm.js 交互式 PTY、多标签和可拖动分屏、保存布局、跨终端搜索、常用命令、输入锁、SFTP 侧栏 |
| [监控](docs/OPERATIONS.md#概览历史和告警) | 分组、标签、收藏、资源与网络趋势、CSV 导出、阈值与离线告警、确认接手和维护静默 |
| [文件](docs/FILES.md) | SFTP 传输队列、跨主机复制、SHA-256 回读校验、CodeMirror 编辑与差异预览、权限管理。单文件上限 512 MiB |
| [存储](docs/OPERATIONS.md#目录和大文件) | 查看挂载点和空间，扫描目录占用并逐层下钻，按大小查找文件，在同一登录和节点的 30 分钟分析会话内跨页复用报告 |
| [网络拓扑](docs/OPERATIONS.md#网络拓扑) | 在源码构建中按外网、内网与本机查看端口放行路径，检查 Docker 转发、监听进程和活跃流量 |
| [系统](docs/OPERATIONS.md) | 查看和控制 systemd 服务，定位关联进程与日志，管理受支持的 Fail2Ban 和防火墙规则 |
| [安全平台](docs/OPERATIONS.md#安全平台) | 默认每 2 分钟只读巡检在线节点，也可手动探测。按 SSH、服务、系统、身份和网络五个平面核查异常登录、可疑自启、持续高 CPU、关键路径权限和监听风险 |
| [权限](docs/ACCESS.md) | 修改账号名、按节点和时限授权、TOTP 与恢复码、撤销会话、盘点登录密钥复用、复核审计历史 |

**常用快捷键**　`Alt + T` 新建连接，`Alt + Shift + P` 切换终端，`Alt + Shift + G` 搜索全部终端输出，`Alt + Shift + E` 打开文件侧栏。默认断线保护允许原页面在网络中断后最多 45 秒内尝试续接原 PTY。输入不会重放。刷新页面或平台重启后需要新建连接。

**弱网操作**　点击窗格底部的波形图标查看往返延迟、抖动和压缩节省量。回显慢时按 `Alt + Shift + I` 本地编辑单行，核对目标后一次填入，不附带回车。编辑框会明文显示文字，请勿在此输入密码或令牌。详见[弱网操作说明](docs/TERMINAL.md#弱网操作)。

### 界面预览

点击图片查看原图。首屏的分屏终端来自隔离的 Ubuntu 24.04 虚拟机。下图使用隔离测试端与示例数据。[查看全部 20 张截图与操作说明](docs/PREVIEW.md)

| 集群资源趋势 | 目录占用分析 |
| :---: | :---: |
| [![六节点的资源趋势与可用率](docs/screenshots/fleet.png)](docs/screenshots/fleet.png) | [![目录占用环形图与逐级下钻](docs/screenshots/disk.png)](docs/screenshots/disk.png) |
| **配置文件差异** | **告警处理状态** |
| [![SFTP 编辑器中 JSON 文件的修改对比](docs/screenshots/diff.png)](docs/screenshots/diff.png) | [![浅色模式下的 CPU 和根分区告警](docs/screenshots/alerts.png)](docs/screenshots/alerts.png) |
| **安全平台** | **SSH 认证记录** |
| [![五个安全平面的风险线索、登录趋势和检查覆盖](docs/screenshots/security.png)](docs/screenshots/security.png) | [![按来源查看 SSH 成功与失败记录](docs/screenshots/security-logins.png)](docs/screenshots/security-logins.png) |

<details>
<summary>查看成员授权、审计和手机界面</summary>

| 按节点限时授权 | 审计记录与核验 |
| :---: | :---: |
| [![运维员的节点范围和八小时访问期限](docs/screenshots/scope.png)](docs/screenshots/scope.png) | [![审计日志、检查点与导出](docs/screenshots/audit.png)](docs/screenshots/audit.png) |

| 集群概览 | 文件管理 | 进程监控 |
| :---: | :---: | :---: |
| [![手机上的资源概览](docs/screenshots/mobile.png)](docs/screenshots/mobile.png) | [![手机上的 SFTP 操作](docs/screenshots/mobile-files.png)](docs/screenshots/mobile-files.png) | [![手机上的进程资源卡片](docs/screenshots/mobile-processes.png)](docs/screenshots/mobile-processes.png) |

</details>

## 安全与备份

Portal 面向一个受信管理域。平台主机能使用所有已登记的凭据，管理员浏览器能操作已授权节点。请使用受控的管理终端、专用网络和独立救援通道。当前版本为单机部署，不提供跨主机高可用或租户间强隔离。

- **分配角色。** 观察员看已授权节点的状态和资源。运维员还可使用相应 SSH 身份执行命令、读写文件。管理员管理全部节点、凭据、成员和策略。选择「全部节点」也会授权未来新增的节点。可在「成员权限」要求团队启用两步验证。
- **保管凭据。** 数据记录经认证加密后存入本地库。已保存的 SSH 秘密不会通过管理查询接口返回。平台进程在连接时需要解密，必须保护平台操作系统、主密钥和备份。
- **独立核查审计。** 记录操作主体、时间、目标和结果，保留最近 100,000 条事件。终端输入和完整屏幕不写入审计。定期将审计检查点保存到独立位置，复核历史是否连续。
- **上线前演练恢复。** 先安排停机，执行 `verify`，用 `backup` 导出快照。将快照与对应版本的主密钥分开保管，再到隔离主机验证恢复。两者缺一不可。[完整备份与恢复命令](docs/RECOVERY.md#备份)

## 服务管理

安装后的程序位于 `/usr/local/bin/portal`，服务单元位于 `/etc/systemd/system/portal.service`，状态目录为 `/var/lib/portal`，主密钥为 `/etc/portal/master.key`。使用下列命令按需操作。**停止或重启服务会中断活动终端和传输。**

| 目的 | 在平台主机上执行 |
| --- | --- |
| 状态 | `sudo /usr/local/bin/portal status` 或 `sudo journalctl -u portal.service --since today --no-pager` |
| 启停 | `sudo /usr/local/bin/portal start`、`sudo /usr/local/bin/portal stop` 或 `sudo /usr/local/bin/portal restart` |
| 来源 | `sudo /usr/local/bin/portal configure --web-cidr=10.60.0.0/16`，替换为实际网段 |
| 代理域名 | `sudo /usr/local/bin/portal configure --proxy-domain=portal.example.com`，使用 `--proxy-domain=` 关闭 |
| 升级 | 校验新文件并赋予执行权限，用受管目录外的新版本执行 `sudo ./portal-new upgrade` |
| 回退 | `sudo /usr/local/bin/portal rollback`，恢复最近一次受管变更前的程序及网络配置 |
| 卸载 | `sudo /usr/local/bin/portal uninstall`，停用服务并移除受管程序和单元，**保留数据库、证书与主密钥** |

变更前先备份。回退不恢复数据库、证书或主密钥。重装时重新指定监听和网段选项，沿用已有实例时省略 `--admin` 和 `--password-stdin`。详见[服务管理和卸载](docs/DEPLOYMENT.md#服务管理和卸载)。

## 常见问题

| 现象 | 建议先检查 |
| --- | --- |
| GitHub 下载提示 404 | 打开[发布页](https://github.com/gryphs/portal/releases/latest)，核对标签和文件名。 |
| 无法打开管理页 | 直连使用 HTTPS 11888，域名代理使用 HTTPS 443。核对服务状态、监听 IP、来源限制和防火墙。 |
| 首页正常，终端连不上 | `health` 检查 HTTPS 首页和匿名会话限制。再用「平台设置 → 检测连接」检查 WSS。若失败，先复核证书信任、同源地址和代理支持。 |
| WSS 正常，只有个别节点失败 | 核对目标网段、SSH 端口、主机指纹、登录账号与 PTY 权限。指纹变化需独立核查。 |
| 终端可用，部分工具不可用 | 文件管理依赖 SFTP，系统服务依赖 systemd，日志和安全模块还受节点工具及账号权限限制。[逐项核对](docs/OPERATIONS.md#节点适配范围) |
| 提示操作过于频繁或 HTTP 429 | 先按提示等待。管理员可在「平台设置 → SSH 运行状态」查看工具连接、缓存和限流统计。参见[工具限流与排查](docs/OPERATIONS.md#工具限流与排查)。 |

## 从源码构建

以原生 Linux amd64 构建发布标签为例。构建机需要 Git、GNU Make、Go 1.26.5 或更高版本、Node.js 24 或更高版本及 npm。以下克隆命令使用已登录的 `gh`，打包检查还需要 GNU binutils 的 `readelf`。

```sh
gh repo clone gryphs/portal -- \
  --branch v1.4.0 --depth 1
cd portal
make build VERSION=1.4.0 ARCH=amd64
./bin/portal version
make verify-binary VERSION=1.4.0 \
  ARCH=amd64
```

产物为 `bin/portal`。Go 服务内嵌 React 与 TypeScript 前端，使用 xterm.js、CodeMirror 和 Web Worker。较大文件的浏览器摘要计算优先使用 WebAssembly，禁用时可回退。`make check` 运行常规检查，`make race` 检查 Go 竞态，`make e2e-only` 在配置好 Playwright 的隔离环境验证已构建程序。

## 文档索引

| 我想了解 | 入口 |
| --- | --- |
| 安装与日常操作 | [部署与诊断](docs/DEPLOYMENT.md) · [界面导览](docs/PREVIEW.md) · [终端与快捷键](docs/TERMINAL.md) · [文件与校验](docs/FILES.md) · [节点运维](docs/OPERATIONS.md) |
| 权限和数据安全 | [角色与凭据](docs/ACCESS.md) · [架构与信任边界](docs/ARCHITECTURE.md) · [备份、恢复与审计](docs/RECOVERY.md) |
| 版本与交付 | [最新发行版](https://github.com/gryphs/portal/releases/latest) · [构建与供应链清单](docs/BUILD.md) · [验收记录](docs/VERIFICATION.md) · [逐次更新](docs/CHANGELOG.md) |
| 参与改进 | [参与指南](CONTRIBUTING.md) · [开发准则](AGENTS.md) · [反馈问题与建议](https://github.com/gryphs/portal/issues/new/choose) · [私下报告安全问题](SECURITY.md) |

发行页附有该版本的离线手册、校验清单、CycloneDX SBOM 和第三方许可。也可在本机用 `./portal sbom` 和 `./portal notices` 导出。
