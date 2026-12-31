// Command portal runs the web application and manages its local Linux instance.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
	"portal/internal/identity"
	"portal/internal/platform"
	"portal/internal/provenance"
	"portal/internal/service"
	"portal/internal/store"
	"portal/internal/transport"
	"portal/internal/vault"
	"portal/web"
)

var version = "dev"

type cli struct {
	in       *os.File
	out, err io.Writer
	managed  bool
}

func main() {
	if err := protect(); err != nil {
		fmt.Fprintln(os.Stderr, "Portal:", err)
		os.Exit(1)
	}
	exe, _ := os.Executable()
	c := cli{os.Stdin, os.Stdout, os.Stderr, filepath.Clean(exe) == service.Binary}
	if err := c.run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Portal:", explain(err))
		os.Exit(1)
	}
}

func protect() error {
	if os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return errors.New("不支持以 setuid 或 setgid 程序运行")
	}
	syscall.Umask(0077)
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	return nil
}

func explain(err error) error {
	var hint string
	switch {
	case errors.Is(err, store.ErrCheckpoint):
		hint = "无法识别审计检查点，请使用 Portal 导出的完整文件"
	case errors.Is(err, store.ErrBehind):
		hint = "审计链短于独立保存的检查点，请核对实例和恢复记录"
	case errors.Is(err, store.ErrMismatch):
		hint = "同序号的审计签名不一致，请保留现状，独立核对实例和历史"
	case errors.Is(err, store.ErrOutsideWindow):
		hint = "检查点早于保留范围，无法判断连续性，请使用更新的可信检查点"
	case errors.Is(err, store.ErrChain):
		hint = "审计链校验失败，请保存证据并从可信快照检查"
	case errors.Is(err, transport.ErrIngress):
		hint = "请检查 --web-cidr，使用网络地址或单台主机的 /32、/128 前缀，最多 64 个网段"
	case errors.Is(err, transport.ErrProxyDomain):
		hint = "请检查 --proxy-domain，使用逗号分隔的完整域名，不含协议、端口、路径或通配符，最多 64 个"
	case errors.Is(err, identity.ErrPassword):
		hint = "密码应至少含 15 个字符，不超过 512 字节，请使用独特的长口令"
	case errors.Is(err, identity.ErrName), errors.Is(err, identity.ErrProfile):
		hint = accountNameRequirements
	case errors.Is(err, bolt.ErrTimeout):
		hint = "数据库正在使用，请先停止对应的 Portal 实例"
	case errors.Is(err, vault.ErrOpen):
		hint = "无法验证数据库，请检查主密钥与备份是否匹配"
	case errors.Is(err, vault.ErrPermissions):
		hint = "请检查私有目录和文件权限，目录使用 0700，文件使用 0600"
	case errors.Is(err, platform.ErrRotationPending):
		hint = "主密钥轮换尚未完成，请先停止服务并使用 rotate-key --resume 继续"
	case errors.Is(err, platform.ErrRotationMismatch):
		hint = "轮换文件与已记录的状态不一致，请保留所有文件并检查备份"
	case errors.Is(err, service.ErrPending):
		hint = "上一次升级尚未完成，请运行 portal rollback 恢复"
	case errors.Is(err, service.ErrNoPrevious):
		hint = "没有可恢复的受管版本"
	case errors.Is(err, service.ErrInUse):
		hint = "其他服务管理操作正在运行，请稍后重试"
	case errors.Is(err, service.ErrInstalled):
		hint = "已存在受管服务，请使用 portal status 查看状态"
	case errors.Is(err, service.ErrForeign):
		hint = "现有文件、路径或服务归属不明确，已停止操作"
	case errors.Is(err, service.ErrIdentity):
		hint = "服务需要独立的动态身份，请检查 portal-svc 静态账号、组、附属成员和 systemd 动态 UID/GID 范围"
	case errors.Is(err, service.ErrRoot):
		hint = "管理系统服务需要 root 权限"
	default:
		return err
	}
	return fmt.Errorf("%s (%w)", hint, err)
}

func (c cli) run(args []string) error {
	cfg, err := c.parse(args)
	if err != nil || cfg.action == "" {
		return err
	}
	if cfg.action == "sbom" || cfg.action == "notices" {
		name := provenance.SBOM
		if cfg.action == "notices" {
			name = provenance.Notices
		}
		data, err := provenance.Read(name)
		if err != nil {
			return err
		}
		_, err = c.out.Write(data)
		return err
	}
	if cfg.action == "version" {
		fmt.Fprintf(c.out, "Portal %s %s/%s %s\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return nil
	}
	if cfg.action == "unit" {
		raw, err := service.UnitContent(cfg.unit)
		if err == nil {
			fmt.Fprint(c.out, raw)
		}
		return err
	}
	manager := service.System()
	paths := cfg.paths
	ctx := context.Background()
	switch cfg.action {
	case "health":
		return c.health(ctx, cfg)
	case "install":
		if _, err := web.Handler(); err != nil {
			return err
		}
		if err := manager.Prepare(ctx); err != nil {
			return err
		}
		paths = manager.Paths()
		ready, err := paths.Initialized()
		if err != nil {
			return err
		}
		if !ready {
			if _, err = c.initialize(paths, cfg); err != nil {
				return err
			}
		} else {
			if cfg.passwordIn || cfg.adminSet {
				return errors.New("已有保留数据，重装不会重置管理员。若要恢复账号，请使用 reset-password --system")
			}
			db, err := paths.Open()
			if err != nil {
				return err
			}
			err = db.Verify()
			if err == nil {
				_, err = paths.EnsureCertificate(db, cfg.extra, false)
			}
			db.Close()
			if err != nil {
				return err
			}
			fmt.Fprintln(c.out, "已验证保留的数据库和主密钥，将沿用现有账号。")
		}
		// /proc/self/exe pins the running inode even if the original path was
		// replaced while the installer awaited local password entry.
		if err := manager.Install(ctx, "/proc/self/exe", version, cfg.unit); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "已安装并启动 portal.service，开机自动启动。")
		return c.printPublic(paths, false)
	case "upgrade", "configure", "rollback":
		var state service.ChangeResult
		if cfg.action == "rollback" {
			state, err = manager.Rollback(ctx)
		} else {
			exe := ""
			if cfg.action == "upgrade" {
				if _, err := web.Handler(); err != nil {
					return err
				}
				exe = "/proc/self/exe"
			}
			state, err = manager.Upgrade(ctx, exe, version, cfg.changes)
		}
		if err != nil {
			return err
		}
		label := "程序与配置未变化"
		if state.Changed {
			label = "程序与配置已更新"
		}
		if cfg.action == "rollback" {
			label = "已恢复上一版程序与配置，数据库未回退"
		}
		active := "已停止"
		if state.Active {
			active = "运行中"
		}
		fmt.Fprintf(c.out, "%s。Portal %s，服务%s。\n", label, state.Version, active)
		return nil
	case "uninstall":
		if err := manager.Uninstall(ctx); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "已停用并卸载 portal.service。已保留 %s 和 %s，请分别妥善保管。\n", service.Data, service.Key)
		return nil
	case "start", "stop", "restart", "status":
		info, err := manager.Manage(ctx, cfg.action)
		if info != "" {
			fmt.Fprintln(c.out, info)
		}
		if err == nil && cfg.action != "status" {
			fmt.Fprintln(c.out, service.Name, cfg.action, "OK")
		}
		return err
	case "rotate-key":
		if err := paths.Rotate(cfg.out, cfg.resume); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "主密钥和数据加密密钥已轮换，校验通过。请分别备份新主密钥和新快照，并为历史快照妥善保留旧密钥。")
		return nil
	case "restore":
		cert, err := paths.Restore(cfg.from, cfg.extra)
		if err != nil {
			return err
		}
		fmt.Fprintln(c.out, "恢复完成。请复核快照日期后的账号、恢复码、SSH 凭据和权限变更。")
		return c.printCert(paths, cert, false)
	case "init":
		cert, err := c.initialize(paths, cfg)
		if err != nil {
			return err
		}
		return c.printCert(paths, cert, false)
	case "serve", "run":
		if err := service.CheckRuntime(paths.Key); err != nil {
			return err
		}
		handler, err := web.Handler()
		if err != nil {
			return err
		}
		ready, err := paths.Initialized()
		if err != nil {
			return err
		}
		if !ready {
			if cfg.action != "run" {
				return errors.New("本地实例尚未初始化，请先运行 portal init 或 portal run")
			}
			cert, err := c.initialize(paths, cfg)
			if err != nil {
				return err
			}
			if err = c.printCert(paths, cert, false); err != nil {
				return err
			}
		} else if cfg.passwordIn || cfg.adminSet {
			return errors.New("已有实例，启动时不可更改账号或传入密码")
		}
		serving, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		return platform.Serve(serving, platform.ServeConfig{Paths: paths, Bind: cfg.unit.Bind, Extra: cfg.extra, Policy: cfg.policy, Ingress: cfg.ingress, Version: version, Web: handler})
	case "cert":
		if !cfg.renew {
			return c.printPublic(paths, cfg.pem)
		}
	}
	db, err := paths.Open()
	if err != nil {
		return err
	}
	defer db.Close()
	switch cfg.action {
	case "verify":
		return c.verify(ctx, db, cfg)
	case "backup":
		if cfg.out == "" {
			return errors.New("请用 --out 指定新的备份文件路径")
		}
		if err := db.Audit(store.Actor{Name: "local"}, "platform.backup", "", "started"); err != nil {
			return err
		}
		if err := platform.Backup(db, cfg.out); err != nil {
			db.Audit(store.Actor{Name: "local"}, "platform.backup", "", "failed")
			return err
		}
		if err := db.Audit(store.Actor{Name: "local"}, "platform.backup", "", "ok"); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "已写入加密快照 %s\n请独立备份主密钥 %s，恢复时两者缺一不可。\n", cfg.out, paths.Key)
	case "reset-password":
		if err := db.Verify(); err != nil {
			return err
		}
		name, err := c.accountName(cfg, "输入要重设密码的账号名  ")
		if err != nil {
			return err
		}
		password, err := c.password(cfg.passwordIn)
		if err != nil {
			return err
		}
		if err := identity.ResetLocal(db, name, password, cfg.resetMFA); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "已在本机重设账号密码。")
	case "cert":
		if err := db.Verify(); err != nil {
			return err
		}
		cert, err := paths.EnsureCertificate(db, cfg.extra, true)
		if err != nil {
			return err
		}
		return c.printCert(paths, cert, cfg.pem)
	default:
		return errors.New("未知操作")
	}
	return nil
}

func (c cli) initialize(p platform.Paths, cfg options) (transport.Certificate, error) {
	if exists, err := p.Initialized(); err != nil {
		return transport.Certificate{}, err
	} else if exists {
		return transport.Certificate{}, store.ErrConflict
	}
	name, err := c.accountName(cfg, "设置 Portal 管理员账号名  ")
	if err != nil {
		return transport.Certificate{}, err
	}
	fmt.Fprintf(c.err, "创建 Portal 平台管理员 %s。密码至少 15 个字符。\n", name)
	password, err := c.password(cfg.passwordIn)
	if err != nil {
		return transport.Certificate{}, err
	}
	return p.Init(name, password, cfg.extra)
}

func (c cli) printPublic(p platform.Paths, pem bool) error {
	cert, err := p.PublicCertificate()
	if err != nil {
		return err
	}
	return c.printCert(p, cert, pem)
}

func (c cli) printCert(p platform.Paths, cert transport.Certificate, pem bool) error {
	if pem {
		_, err := c.out.Write(cert.Public)
		return err
	}
	_, err := fmt.Fprintf(c.out, "入口      https://<平台主机 IP>:%s\n证书      %s\nSHA-256   %s\n有效期至  %s\n覆盖地址  %s\n首次登录前，请通过独立渠道核对证书指纹。\n",
		transport.Port, p.Certificate(), cert.Fingerprint, cert.Expires.UTC().Format("2006-01-02 15:04 UTC"), strings.Join(cert.Names, ", "))
	return err
}
