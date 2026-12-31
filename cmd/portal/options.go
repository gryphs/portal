package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"

	"portal/internal/identity"
	"portal/internal/platform"
	"portal/internal/remote"
	"portal/internal/service"
	"portal/internal/transport"
)

const usage = `Portal · Linux 多节点运维平台

用法  portal [命令] [选项]

本地运行
  run                初始化缺失的实例并在 HTTPS 11888 启动
  init               本地创建管理员、主密钥、数据库和自签名证书
  serve              在前台运行已初始化实例
  cert               显示证书、SHA-256 指纹和覆盖地址
  health             校验证书、HTTPS 首页和会话访问控制
  version            查看版本及运行平台
  sbom               输出内嵌 CycloneDX 组件清单
  notices            输出第三方许可证和声明

Linux 系统服务
  install            安装为 systemd 服务并启动，保留已有状态
  upgrade            从当前程序升级受管服务，未指定的设置保持不变
  configure          更新服务监听地址、反向代理域名、入口或 SSH 网段
  rollback           恢复上一版程序与受管配置，不回退数据库
  status             查看服务状态
  start / stop       启动或停止服务
  restart            重新启动服务
  uninstall          停用并移除受管程序和单元，保留数据和主密钥
  unit               仅打印待安装的 systemd 单元

本地维护（请先停止服务）
  backup             导出加密快照，主密钥需另行保管
  restore            使用原主密钥恢复到新目录
  verify             验证数据和审计链，可比对和保存独立检查点
  rotate-key         轮换主密钥并重加密数据，需指定 --old-key-out 或 --resume
  reset-password     直接在平台主机重设账号密码
  cert --renew       重新签发证书，使用 --san 指定要保留的附加地址

独立运行默认使用当前目录中的 .portal。在已安装的程序上不带参数时查看服务状态。
首次初始化会询问账号名和密码。每个命令可加 --help 查看选项。`

const accountNameRequirements = "账号需以英文字母开头，长度 2–40，可包含字母、数字、点、横线与下划线"

type options struct {
	ip, certFile                                       string
	asJSON                                             bool
	action, admin, out, from                           string
	passwordIn, adminSet, resetMFA, renew, pem, resume bool
	paths                                              platform.Paths
	policy                                             remote.Policy
	ingress                                            transport.Ingress
	extra                                              []string
	unit                                               service.Config
	changes                                            service.Changes
}

func (c cli) parse(args []string) (cfg options, err error) {
	action := "run"
	if c.managed && len(args) == 0 {
		action = "status"
	}
	if len(args) != 0 {
		switch args[0] {
		case "-h", "--help", "help":
			if len(args) == 2 && args[0] == "help" {
				return c.parse([]string{args[1], "--help"})
			}
			fmt.Fprintln(c.out, usage)
			return cfg, nil
		case "-v", "--version":
			action = "version"
			args = args[1:]
		default:
			if !strings.HasPrefix(args[0], "-") {
				action = args[0]
				args = args[1:]
			}
		}
	}
	if !slices.Contains([]string{"run", "init", "serve", "cert", "health", "version", "sbom", "notices", "install", "upgrade", "configure", "rollback", "status", "start", "stop", "restart", "uninstall", "unit", "backup", "restore", "verify", "rotate-key", "reset-password"}, action) {
		return cfg, errors.New("未知命令，请使用 portal --help")
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var dir, key, san string
	var system bool
	maintenance := slices.Contains([]string{"cert", "health", "backup", "restore", "verify", "rotate-key", "reset-password"}, action)
	if maintenance || action == "run" || action == "serve" || action == "init" {
		fs.StringVar(&dir, "data-dir", "", "实例数据目录，独立运行默认为 .portal")
		if action != "health" {
			fs.StringVar(&key, "key-file", "", "主密钥路径，默认为数据目录下的 master.key")
		}
	}
	if maintenance {
		fs.BoolVar(&system, "system", false, "使用系统服务的数据和主密钥路径")
	}
	if action == "run" || action == "init" || action == "install" || action == "reset-password" {
		fs.StringVar(&cfg.admin, "admin", "", "平台账号名，省略时使用终端提示")
		fs.BoolVar(&cfg.passwordIn, "password-stdin", false, "从管道或受保护的文件读取一行密码，须指定 --admin")
	}
	if slices.Contains([]string{"install", "serve", "init", "run", "restore", "cert"}, action) {
		fs.StringVar(&san, "san", "", "附加的 HTTPS 证书 IP 或域名，用逗号分隔")
	}
	if slices.Contains([]string{"run", "serve", "install", "unit", "upgrade", "configure"}, action) {
		fs.StringVar(&cfg.unit.Bind, "bind", "", "监听的本机 IP，默认全部接口，始终监听 127.0.0.1，端口固定 11888")
		fs.StringVar(&cfg.unit.ProxyDomains, "proxy-domain", "", "允许通过本机 127.0.0.1 反向代理的 HTTPS 域名（443），多个用逗号分隔，留空关闭")
		fs.StringVar(&cfg.unit.Clients, "web-cidr", "", "只允许指定网段直连 HTTPS 和 WSS，多个 CIDR 用逗号分隔")
		fs.StringVar(&cfg.unit.Networks, "ssh-cidr", "", "只允许 SSH 访问指定网段，多个 CIDR 用逗号分隔")
	}
	switch action {
	case "health":
		fs.StringVar(&cfg.ip, "ip", "127.0.0.1", "平台入口 IPv4 或 IPv6 地址，不含协议和端口")
		fs.StringVar(&cfg.certFile, "cert-file", "", "独立核对过的公共 PEM 证书，用于在另一台机器检查入口")
		fs.BoolVar(&cfg.asJSON, "json", false, "成功时输出 JSON")
	case "rotate-key":
		fs.StringVar(&cfg.out, "old-key-out", "", "旧主密钥的备份路径，指定数据目录外私有目录中的新文件")
		fs.BoolVar(&cfg.resume, "resume", false, "继续未完成的轮换")
	case "verify":
		fs.StringVar(&cfg.from, "checkpoint", "", "比对独立留存的 Portal 检查点 JSON 文件")
		fs.StringVar(&cfg.out, "save-checkpoint", "", "验证通过后保存新的检查点到私有目录，不覆盖已有文件")
	case "backup":
		fs.StringVar(&cfg.out, "out", "", "受保护目录中的新快照路径，父目录归当前用户，权限 0700")
	case "restore":
		fs.StringVar(&cfg.from, "from", "", "要恢复的加密快照路径")
	case "cert":
		fs.BoolVar(&cfg.pem, "pem", false, "仅输出证书的公共 PEM")
		fs.BoolVar(&cfg.renew, "renew", false, "停机重新签发并替换附加地址列表")
	case "reset-password":
		fs.BoolVar(&cfg.resetMFA, "reset-mfa", false, "同时解除两步验证并撤销所有恢复码")
	}
	if err = fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(c.out, "用法  portal %s [选项]\n", action)
		fs.SetOutput(c.out)
		fs.PrintDefaults()
		return cfg, nil
	} else if err != nil || fs.NArg() != 0 {
		return cfg, fmt.Errorf("选项错误，请查看 portal %s --help。请勿在参数中传递密码", action)
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "cert-file":
			if strings.TrimSpace(cfg.certFile) == "" {
				err = errors.New("请指定公共 PEM 证书路径")
			}
		case "checkpoint", "save-checkpoint":
			if strings.TrimSpace(f.Value.String()) == "" {
				err = errors.New("请指定检查点文件路径")
			}
		case "admin":
			cfg.adminSet = true
		case "bind":
			cfg.changes.Bind = &cfg.unit.Bind
		case "web-cidr":
			cfg.changes.Clients = &cfg.unit.Clients
		case "proxy-domain":
			cfg.changes.ProxyDomains = &cfg.unit.ProxyDomains
		case "ssh-cidr":
			cfg.changes.Networks = &cfg.unit.Networks
		}
	})
	if err != nil {
		return cfg, err
	}
	if action == "rotate-key" && cfg.resume != (cfg.out == "") {
		return cfg, errors.New("请指定 --old-key-out 备份旧密钥，或使用 --resume 继续未完成的轮换")
	}
	if action == "configure" && cfg.changes == (service.Changes{}) {
		return cfg, errors.New("请用 --bind、--proxy-domain、--web-cidr 或 --ssh-cidr 指定修改项，未指定的设置会保留")
	}
	if action == "health" {
		if cfg.certFile != "" && (system || dir != "") {
			return cfg, errors.New("--cert-file 与 --system 或 --data-dir 不可同时使用")
		}
		if _, err = transport.HealthIP(cfg.ip); err != nil {
			return cfg, err
		}
	}
	if system && (dir != "" || key != "") {
		return cfg, errors.New("--system 与自定义路径不可同时使用")
	}
	if maintenance && (system || c.managed && dir == "" && key == "") {
		cfg.paths = service.System().Paths()
	} else {
		if dir == "" {
			dir = ".portal"
		}
		dir, err = filepath.Abs(dir)
		if err != nil {
			return cfg, err
		}
		if key == "" {
			key = filepath.Join(dir, "master.key")
		} else {
			key, err = filepath.Abs(key)
			if err != nil {
				return cfg, err
			}
		}
		cfg.paths = platform.Paths{Dir: dir, Key: key}
		if key == cfg.paths.Database() || key == cfg.paths.Certificate() {
			return cfg, errors.New("密钥不能与实例文件使用相同路径")
		}
	}
	if action == "cert" && san != "" && !cfg.renew {
		return cfg, errors.New("更改附加证书地址请同时指定 --renew")
	}
	if cfg.extra, err = transport.ParseNames(san); err != nil {
		return cfg, err
	}
	if _, err = transport.Address(cfg.unit.Bind); err != nil {
		return cfg, err
	}
	if cfg.ingress, err = transport.ParseIngress(cfg.unit.Clients); err != nil {
		return cfg, err
	}
	if cfg.ingress, err = cfg.ingress.WithProxyDomains(cfg.unit.ProxyDomains); err != nil {
		return cfg, err
	}
	cfg.unit.ProxyDomains = strings.Join(cfg.ingress.ProxyDomains(), ",")
	if cfg.policy, err = remote.ParsePolicy(cfg.unit.Networks); err != nil {
		return cfg, errors.New("请检查 --ssh-cidr，使用网络地址或单台主机的 /32、/128 前缀，最多 64 个网段")
	}
	if cfg.adminSet {
		if cfg.admin, err = identity.ParseName(cfg.admin); err != nil {
			return cfg, err
		}
	}
	cfg.action = action
	return cfg, nil
}

func (c cli) accountName(cfg options, prompt string) (string, error) {
	if cfg.adminSet {
		return cfg.admin, nil
	}
	if cfg.passwordIn || !term.IsTerminal(int(c.in.Fd())) {
		return "", errors.New("请在交互式终端输入账号名，或通过 --admin 指定账号名")
	}
	input := bufio.NewReader(c.in)
	for {
		fmt.Fprint(c.err, prompt)
		line, err := input.ReadString('\n')
		if err != nil {
			return "", err
		}
		name, err := identity.ParseName(line)
		if err == nil {
			return name, nil
		}
		fmt.Fprintln(c.err, accountNameRequirements)
	}
}

func (c cli) password(stdin bool) (string, error) {
	fd := int(c.in.Fd())
	if stdin {
		if term.IsTerminal(fd) {
			return "", errors.New("--password-stdin 仅接受重定向或管道，交互输入请省略该选项")
		}
		line, err := bufio.NewReaderSize(c.in, 1024).ReadSlice('\n')
		defer clear(line)
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", identity.ErrPassword
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if len(line) == 0 || len(line) > 512 {
			return "", identity.ErrPassword
		}
		return string(line), nil
	}
	if !term.IsTerminal(fd) {
		return "", errors.New("需要交互式终端，或通过 --password-stdin 从安全管道输入密码")
	}
	prompt := func(label string) ([]byte, error) {
		fmt.Fprint(c.err, label)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(c.err)
		return b, err
	}
	first, err := prompt("输入新密码  ")
	defer clear(first)
	if err != nil {
		return "", err
	}
	second, err := prompt("再次输入    ")
	defer clear(second)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(first, second) {
		return "", errors.New("两次输入的密码不一致")
	}
	return string(first), nil
}
