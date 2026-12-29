# Portal 界面预览

以下为测试期间的实际浏览器截图。登录页与控制台均使用二进制内嵌资源。集群、存储和手机视图使用六个隔离的 SSH 协议测试端以及可重复的采样数据。终端和服务详情通过隔离 Ubuntu 24.04 虚拟机的真实 OpenSSH 连接获取。新安装的实例没有预置节点或模拟指标。

## 登录

![Portal 登录页](screenshots/login.png)

## 集群概览

按分组查看在线节点、CPU、内存、根分区和网络趋势。下方列表可直接连接终端。

![六个测试节点的集群概览](screenshots/fleet.png)

## SSH 工作台

同一台 Linux 测试机的两个独立 PTY。左侧是运行中的彩色 `top`，右侧查看系统和服务信息。支持将不同节点放入相邻窗格，详见[工作台操作](TERMINAL.md)。

![两个真实 SSH 终端](screenshots/ssh.png)

## 节点管理

![分组和节点列表](screenshots/nodes.png)

## 存储分析

![目录占用环形图和可下钻的一级目录](screenshots/disk.png)

## 系统服务

可查看服务触发来源、运行信息和依赖关系，跳转到进程与日志。图中的 SSH 服务显示 `ssh.socket` 触发来源。

![Ubuntu SSH 服务详情](screenshots/real-unit.png)

## 窄屏

390 像素宽度的概览页。侧栏收起后可从左上角展开，趋势图支持放大查看。

![手机宽度的概览页](screenshots/mobile.png)
