package api

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
)

// The same decoder and argument checks serve the read-only preview and the
// write. The preview route cannot enter execute with a write grant.
func (s *Server) changeRoute(pattern string, timeout time.Duration, fn handler) {
	s.route(pattern+"/preview", hostTool, false, 30*time.Second, func(q *request) (any, error) {
		q.preview = true
		return fn(q)
	})
	s.route(pattern, hostWrite, false, timeout, fn)
}

type reviewField struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Path  bool   `json:"path,omitempty"`
}

type writePreview struct {
	linux.CommandPreview
	Access   linux.Access  `json:"access"`
	Protocol string        `json:"protocol"`
	Node     string        `json:"node"`
	Title    string        `json:"title"`
	Impact   string        `json:"impact"`
	Fields   []reviewField `json:"fields"`

	ConfirmLabel  string    `json:"confirmLabel,omitempty"`
	Confirmations []string  `json:"confirmations"`
	Expires       time.Time `json:"expires"`
}

func (p *writePreview) field(label, value string) {
	if value != "" {
		p.Fields = append(p.Fields, reviewField{Label: label, Value: value})
	}
}

func (p *writePreview) path(label, value string) {
	p.Fields = append(p.Fields, reviewField{Label: label, Value: value, Path: true})
}

func reviewHost(h inventory.Host) string { return h.Name + " · " + h.User + "@" + h.Network() }

func (s *Server) present(q *request, h inventory.Host, preview writePreview, writes []reviewedWrite) (any, error) {
	if q.toolAccess != linux.Read || !q.preview || q.toolHost != h.ID || preview.Title == "" ||
		preview.Impact == "" || len(preview.Fields) == 0 || len(preview.Commands) == 0 {
		return nil, identity.ErrDenied
	}
	if err := q.ctx().Err(); err != nil {
		return nil, err
	}
	preview.Access = linux.Write
	preview.Node = reviewHost(h)
	tokens, expires, err := s.approvals.review(q.reviewer(h), writes)
	if err != nil {
		return nil, err
	}
	preview.Confirmations, preview.Expires = tokens, expires
	return preview, nil
}

type previewWork func(*remote.Tools, inventory.Host) (writePreview, error)

func (s *Server) previewChange(q *request, grant linux.Change, inspect previewWork) (any, error) {
	if !q.preview || q.toolAccess != linux.Read {
		return nil, identity.ErrDenied
	}
	h, err := s.toolHost(q, true)
	if err != nil {
		return nil, err
	}
	var preview writePreview
	err = s.nodes.Tools(q.ctx(), h.ID, h.Revision, linux.Change{}, func(_ context.Context, c *remote.Tools) error {
		var err error
		preview, err = inspect(c, h)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.present(q, h, preview, []reviewedWrite{{scope: writeScope{grant: grant}, transport: preview.Grant}})
}

func servicePreview(a linux.UnitAction) previewWork {
	return func(c *remote.Tools, _ inventory.Host) (writePreview, error) {
		plan, u, err := a.Preview(c)
		if err != nil {
			return writePreview{}, err
		}
		label := map[string]string{"start": "启动", "stop": "停止", "restart": "重启", "reload": "重载", "enable": "启用自启", "disable": "禁用自启"}[a.Action]
		p := writePreview{CommandPreview: plan, Protocol: "SSH", Title: label + "服务"}
		p.field("目标服务", u.Name)
		if u.Fragment != "" {
			p.path("单元文件", u.Fragment)
		}
		p.field("服务别名", strings.Join(u.Aliases, " · "))
		p.field("当前状态", strings.TrimSpace(u.Active+" "+u.Sub))
		p.field("自启状态", u.Enabled)
		if a.Action == "enable" || a.Action == "disable" {
			p.Title = "服务" + label
			p.Impact = "将修改开机自启链接。Also= 等配置还可能更改其他单元的自启状态，当前运行状态不会立即改变。"
		} else {
			p.Impact = "服务脚本和依赖可能影响其他单元，停止或重启可能中断连接。仅展示 systemd 报告的直接关系。"
		}
		for _, g := range []struct {
			name  string
			units []string
		}{
			{"重载传播", u.PropagatesReloadTo}, {"绑定目标", u.BindsTo}, {"持续拉起", u.Upholds},
			{"冲突单元", u.Conflicts}, {"反向冲突", u.ConflictedBy}, {"强依赖", u.Requires}, {"弱依赖", u.Wants},
			{"被强依赖", u.RequiredBy}, {"停止传播", u.PropagatesStopTo}, {"被绑定", u.BoundBy}, {"联动单元", u.ConsistsOf},
			{"所属单元", u.PartOf}, {"被弱依赖", u.WantedBy}, {"触发来源", u.TriggeredBy},
		} {
			p.field(g.name, strings.Join(g.units, " · "))
		}
		if u.Truncated {
			p.Impact += " 部分单元列表已截断。"
		}
		return p, nil
	}
}

func jailPreview(a linux.JailChange, ip string) previewWork {
	return func(c *remote.Tools, _ inventory.Host) (writePreview, error) {
		plan, err := a.Preview(c, ip)
		if err != nil {
			return writePreview{}, err
		}
		p := writePreview{CommandPreview: plan, Protocol: "SSH", Impact: "仅修改 Fail2Ban 的 sshd 监狱运行时状态。请确认备用登录方式可用。"}
		switch a.Action {
		case "banip":
			p.Title = "封禁 IP"
			p.field("禁止登录的来源", a.Value)
		case "unbanip":
			p.Title = "解除封禁"
			p.field("恢复访问的来源", a.Value)
		case "bantime":
			p.Title = "调整封禁时长"
			before := a.Expected + " 秒"
			if a.Expected == "-1" {
				before = "永久"
			}
			p.field("变更", before+" → "+a.Value+" 秒")
		case "maxretry":
			p.Title = "调整失败阈值"
			p.field("变更", a.Expected+" 次 → "+a.Value+" 次")
		}
		return p, nil
	}
}

func firewallPreview(a linux.FirewallChange) previewWork {
	return func(c *remote.Tools, h inventory.Host) (writePreview, error) {
		plan, err := a.Preview(c, h.Port)
		if err != nil {
			return writePreview{}, err
		}
		p := writePreview{CommandPreview: plan, Protocol: "SSH", Title: "添加入站规则", Impact: "访问范围可能立即改变，请保留备用管理通道。将回读规则，未确认完成时不会自动回滚。"}
		if a.Action == "remove" {
			p.Title = "移除入站规则"
		}
		p.field("防火墙", a.Backend)
		policy := "放行"
		if a.Policy == "deny" {
			policy = "拒绝"
		}
		rule := policy + " " + strconv.Itoa(a.Port) + "/" + a.Protocol
		source := a.Source
		if source == "any" {
			source = "所有地址"
		}
		if a.Backend == "ufw" {
			dual := a.Family == "dual"
			if dual {
				p.ConfirmLabel = "确认同时变更 IPv4 和 IPv6"
			}
			if dual || a.Family == "ipv4" {
				p.field("IPv4", rule+" · "+source)
			}
			if dual || a.Family == "ipv6" {
				p.field("IPv6", rule+" · "+source)
			}
			p.field("生效范围", "运行时和永久配置")
		} else {
			p.field("目标规则", rule+" · "+source)
			p.field("默认区域", plan.Zone)
			var scopes []string
			if plan.Runtime {
				scopes = append(scopes, "运行时")
			}
			if plan.Permanent {
				scopes = append(scopes, "永久配置")
			}
			p.field("变更范围", strings.Join(scopes, "和"))
		}
		return p, nil
	}
}

// SFTP uses protocol operations, not shell text. Quote paths for display
// only. The temporary name is randomized on the node for each attempt.
func stagedFile(to string, size int64, edit *linux.FileInfo, verify bool) []string {
	name := strconv.Quote(to)
	commands := []string{
		"REALPATH / LSTAT  " + name,
		"OPEN  <同目录随机临时文件>  CREATE | EXCL | WRITE",
		"FSETSTAT / FSTAT  <临时文件句柄>  确认权限 0600 和大小为零",
	}
	if size >= 0 {
		commands = append(commands, fmt.Sprintf("WRITE  <临时文件句柄>  %d 字节", size))
	} else {
		commands = append(commands, "WRITE  <临时文件句柄>  来源文件数据")
	}
	if edit != nil {
		commands = append(commands, "OPEN / FSTAT / READ  "+name+"  核对原内容", fmt.Sprintf("FSETSTAT  <临时文件句柄>  UID %d / GID %d（如需） · 0%s", edit.UID, edit.GID, edit.Mode))
	}
	commands = append(commands, "fsync@openssh.com（如支持） / FSTAT / CLOSE  核对大小、权限和属主")
	if verify {
		commands = append(commands, "OPEN / FSTAT / READ  <临时文件>  回读校验 SHA-256")
	}
	commands = append(commands, "REALPATH / LSTAT  <临时文件及目标>")
	if edit != nil {
		commands = append(commands, "posix-rename@openssh.com  <临时文件> → "+name)
	} else {
		commands = append(commands, "RENAME  <临时文件> → "+name+"  不覆盖")
	}
	return append(commands, "失败时尝试核对并清理临时文件 · LSTAT / REMOVE（库在失败后可能尝试 RMDIR）")
}

func filePreview(a linux.FileChange) previewWork {
	return func(c *remote.Tools, _ inventory.Host) (writePreview, error) {
		info, err := c.InspectFileChange(a)
		if err != nil {
			return writePreview{}, err
		}
		p := writePreview{Protocol: "SFTP"}
		p.Grant = a.Change()
		p.path("完整路径", a.Path)
		if info.Kind == "file" && a.Action != "chmod" {
			p.field("原文件大小", fmt.Sprintf("%d 字节", info.Size))
		}
		if info.Kind != "" && info.Kind != "link" && a.Action != "chmod" {
			mode := info.Mode
			if len(mode) == 3 {
				mode = "0" + mode
			}
			p.field("原权限", mode)
		}
		name := strconv.Quote(a.Path)
		p.Commands = []string{"REALPATH / LSTAT  " + name}
		switch a.Action {
		case "mkdir":
			p.Title = "新建目录"
			p.Impact = "仅新建此目录，设为 0700 并保留继承的 setgid。初始权限取决于节点。"
			p.Commands = append(p.Commands, "MKDIR  "+name, "REALPATH / LSTAT  "+name, "SETSTAT  "+name+"  0700（保留继承的 setgid）", "REALPATH / LSTAT  "+name+"  核对权限")
		case "create", "edit":
			size := int64(len(a.Content))
			p.field("新内容大小", fmt.Sprintf("%d 字节", size))
			if a.Action == "create" {
				p.Title = "新建文件"
				p.Impact = "以 0600 权限新建文件，不覆盖已有路径。"
				p.Commands = stagedFile(a.Path, size, nil, false)
			} else {
				p.Title = "保存远程文件"
				p.Impact = "校验原内容并原子替换。保留所有者和普通权限，ACL、扩展属性与硬链接关系可能变化。"
				p.Commands = stagedFile(a.Path, size, &info, false)
			}
		case "rename":
			p.Title = "重命名或移动"
			p.path("目标路径", a.Target)
			p.Impact = "原路径将不再可用，不覆盖已有目标。移动目录也会影响其中所有文件的路径。"
			if info.Kind == "link" {
				p.Impact = "仅移动符号链接本身，不覆盖目标。移动相对链接后，它可能指向其他位置。"
			}
			p.Commands = []string{"REALPATH / LSTAT  " + strconv.Quote(a.Target), p.Commands[0], "RENAME  " + name + " → " + strconv.Quote(a.Target)}
		case "chmod":
			p.Title = "修改权限"
			p.field("权限", "0"+info.Mode+" → 0"+a.Mode)
			p.Impact = "仅修改此对象的访问权限。请检查是否扩大了其他用户的访问范围。"
			p.field("UID / GID", fmt.Sprintf("%d / %d", info.UID, info.GID))
			if info.Kind == "file" {
				p.Commands = append(p.Commands, "OPEN / FSTAT  "+name, "FSETSTAT  <已核对的文件句柄>  0"+a.Mode, "FSTAT / CLOSE  核对权限")
			} else {
				p.Commands = append(p.Commands, "SETSTAT  "+name+"  0"+a.Mode, "REALPATH / LSTAT  "+name+"  核对权限")
			}
		case "delete":
			p.ConfirmLabel = "确认永久删除"
			p.Title = "永久删除" + map[string]string{"dir": "目录", "file": "文件", "link": "符号链接"}[info.Kind]
			p.Impact = "删除无法撤销，请先确认已有备份。仅删除空目录、文件或链接本身。"
			op := "REMOVE"
			if info.Kind == "dir" {
				op = "RMDIR"
			}
			p.Commands = append(p.Commands, op+"  "+name)
			if info.Kind != "dir" {
				p.Commands = append(p.Commands, "REMOVE 失败后，SFTP 库还可能尝试 RMDIR / STAT  "+name)
			}
		}
		return p, nil
	}
}

func (s *Server) previewRelay(q *request, op operation, dest inventory.Host, in relayRequest) (any, error) {
	h, err := s.toolHost(q, true)
	if err != nil {
		return nil, err
	}
	p := writePreview{Protocol: "SFTP", Title: "跨节点复制文件", Impact: "将通过平台读取来源文件并发送到另一台节点。目标以 0600 权限新建，回读校验，不覆盖已有文件。"}
	p.path("来源路径 · 读", in.Source)
	p.field("目标节点 · 写", reviewHost(dest))
	p.path("目标路径", in.Destination)
	p.Commands = []string{"来源 · REALPATH / LSTAT / OPEN / FSTAT / READ  " + strconv.Quote(in.Source)}
	p.Commands = append(p.Commands, stagedFile(in.Destination, -1, nil, true)...)
	return s.present(q, h, p, []reviewedWrite{{op.writeScope, op.grant}})
}

type uploadIntent struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

func (s *Server) previewUpload(q *request) (any, error) {
	q.preview = true
	in, err := decode[struct {
		Items []uploadIntent `json:"items"`
	}](q)
	if err != nil {
		return nil, err
	}
	if len(in.Items) < 1 || len(in.Items) > maxBatch {
		return nil, errInput
	}
	h, err := s.toolHost(q, true)
	if err != nil {
		return nil, err
	}
	p := writePreview{Protocol: "SFTP", Title: fmt.Sprintf("上传 %d 个文件", len(in.Items)), Impact: "核对每个目标和文件大小。回读校验 SHA-256 后以 0600 权限新建，不覆盖已有文件。批量任务可能部分完成。"}
	seen := map[string]bool{}
	writes := make([]reviewedWrite, 0, len(in.Items))
	for _, item := range in.Items {
		if seen[item.Path] || item.Size < 0 || item.Size > linux.MaxTransfer || !linux.IsSHA256(item.Digest) {
			return nil, errInput
		}
		if err := (linux.FileChange{Action: "create", Path: item.Path}).Validate(); err != nil {
			return nil, err
		}
		seen[item.Path] = true
		p.path(fmt.Sprintf("%d 字节", item.Size), item.Path)
		p.Commands = append(p.Commands, stagedFile(item.Path, item.Size, nil, true)...)
		grant := linux.UploadChange(item.Path, item.Size, item.Digest)
		writes = append(writes, reviewedWrite{writeScope{grant: grant}, grant})
	}
	return s.present(q, h, p, writes)
}
