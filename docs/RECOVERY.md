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
