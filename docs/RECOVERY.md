# Portal 备份与恢复

在可独立登录的平台主机上操作，先安排维护窗口并断开会话。下文使用已安装的受管服务。若使用下载的副本，请给维护命令加 `--system`。独立运行时停止前台进程，按原配置传入 `--data-dir` 与 `--key-file`。每一实例应拥有独立主密钥。

## 备份

1. 建立两个由 root 持有、权限为 0700 的目录。目标目录应支持 Linux 不覆盖已有文件的原子更名。分别使用独立且受控的存储介质保管加密快照与密钥。示例目录 `/mnt/snapshots` 与 `/mnt/escrow` 需事先准备。不要上传到日志系统、网盘分享链接或源码仓库。
2. 选择新的版本名，记录 UTC 时间、Portal 版本、证书指纹、配置和主密钥版本。以下命令使用 `before` 作为示例版本名。快照导出拒绝覆盖，密钥备份也应拒绝覆盖。
3. 验证两个介质上都已落盘，定期在隔离环境进行恢复演练。仅保留密文或仅保留主密钥均不能完成恢复。

```sh
sudo portal stop
sudo portal verify
sudo portal backup --out=/mnt/snapshots/before.db
sudo sh -ec 'umask 077; set -C; cat /etc/portal/master.key > /mnt/escrow/before.key; cmp /etc/portal/master.key /mnt/escrow/before.key; sync /mnt/escrow/before.key'
sudo portal start
```

密钥文件须归执行维护命令的用户所有，权限 0400 或 0600。受管服务运行时另由 systemd 提供只读凭据。备份中包含数据库时点的用户、口令哈希、两步验证设置、SSH 凭据、TLS 私钥和审计信息。即使实例已弃用，旧备份也要依照敏感资料管理。签名链能检测当前保留区间的事件被修改。整库被回放到旧快照时，需要核对独立留存的审计链头和时间。

## 从快照恢复到空目录

将备份及配套主密钥分别安全复制到隔离主机，目录 0700，文件 0600。恢复命令拒绝覆盖现有数据库或证书，使用原主密钥认证快照，完整校验后生成新的数据库。

```sh
sudo portal restore --from=/mnt/snapshots/before.db \
  --key-file=/mnt/escrow/before.key --data-dir=/root/portal-check
sudo portal verify --key-file=/mnt/escrow/before.key --data-dir=/root/portal-check
```

演练无需启动服务。恢复到全新平台主机时将密钥安全放至 `/etc/portal/master.key`，目录和文件归 root 所有，使用下载的同版程序执行 `sudo ./portal restore --system --from=/mnt/snapshots/before.db`，随后 `sudo ./portal install` 沿用恢复的账号。恢复后的账号状态、主机指纹和审核记录只反映备份时间。重新开放前检查之后发生的权限撤销、密码修改、恢复码使用和凭据变更，必要时更换证书和远程凭据。先限制管理网和 SSH 出站范围，避免两份实例同时管理生产主机。

## 轮换密钥

先完成上述独立备份。停机后确保数据卷可容纳额外一份数据库。旧主密钥将另外备份到 `--old-key-out` 指定的新文件，文件父目录须归当前操作者所有，权限 0700，并位于实例数据目录及其子目录以外。受管服务需以 root 执行。准备完成后才开始切换。

```sh
sudo portal stop
sudo portal rotate-key --old-key-out=/mnt/escrow/retired.key
sudo portal verify
sudo portal backup --out=/mnt/snapshots/after.db
sudo sh -ec 'umask 077; set -C; cat /etc/portal/master.key > /mnt/escrow/after.key; cmp /etc/portal/master.key /mnt/escrow/after.key; sync /mnt/escrow/after.key'
sudo portal start
```

- 数据库逐条认证后使用新的随机密钥重新加密，并重新封装。独立的审计认证密钥保持连续，之前的签名仍可核对。旧快照仍需对应的旧主密钥。
- 轮换时数据目录中的 `.portal-rotation` 标识正在切换。进程中断后如存在该文件，保持服务停止，使用同一程序、路径和权限执行 `sudo portal rotate-key --resume`。命令校验记录签名、文件摘要和新库，再继续上次切换。之后重新执行校验、备份和启动。不要删除标识或自行交换文件。
- 在发布标识前被中断时原实例保持原状。先执行 `verify`，妥善保护可能残留的暂存文件和已生成的备份。若摘要不符或校验失败，保留所有文件并从独立快照在隔离主机恢复。不要把备份覆盖到故障现场。
- 轮换适用于日常维护，无法消除既往泄露。怀疑平台被入侵时，隔离平台、吊销相关账号和 SSH 凭据，在可信环境重建，重新核对目标主机指纹、账号、两步验证和 TLS 信任。将审计材料与外部记录比对，旧审计签名密钥也可能已经泄露。

## 设置和比对独立审计检查点

在可信的运维设备上打开「审计日志」，选择「校验完整性」。校验在同一只读事务内读取各条加密记录，检查保留审计事件的连续序号、前项签名与 HMAC 链头。通过后可选择「保存检查点」，得到只含格式版本、序号和链头签名的 JSON。在线校验本身会新增一条审计记录，因此结果里的链头通常比页面最新的事件早一条。

将检查点存入独立受保护的位置，例如由其他管理员维护的只写归档。后续用「比对检查点」选择可信旧文件，核对后再保存新的检查点。建议在重大变更和备份之前保留一份。按平台的事件量选择核对频率，务必在 100,000 条事件滚动窗口移出之前更新。相关日志保护建议见 [OWASP 日志安全指引](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#protection)。

离线维护时也可用相同文件。输出目录须为执行用户持有的 0700 目录，输入文件限 0600 或 0400 的普通单链接文件。输出拒绝覆盖。以下命令使用已安装的系统服务，按实际路径替换文件名。首次建立检查点时省略 `--checkpoint`。

```sh
sudo portal stop
sudo portal verify --checkpoint=/root/evidence/before.json --save-checkpoint=/root/evidence/after.json
```

通过后用 `sudo portal start` 启动并将新文件移到独立存储。校验失败时先保留现场、查明原因，再决定如何继续。

| 结果 | 应对 |
| --- | --- |
| 当前链短于检查点 | 核对实例、备份时间和恢复记录，可能恢复了旧快照 |
| 同序号签名不同 | 检查是否为另一实例或同一备份的两个历史分支 |
| 检查点早于保留范围 | 连续性未知，需查找更新的可信检查点及外部存档 |
| 本地记录或审计链异常 | 暂停信任该实例，隔离系统，保留当前库、密钥和外部证据 |

检查点只能证明和该检查点的共同历史。它无法检测检查点之后尚未独立记录的事件丢失，也不能证明主机、数据库中的非审计业务数据或掌握主密钥的人员一直可信。恢复旧快照可能产生历史分叉。轮换主密钥保持原审计链连续。
