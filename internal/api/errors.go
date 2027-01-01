package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"portal/internal/alerts"
	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/store"
)

var (
	errInput      = errors.New("invalid request")
	errOrigin     = errors.New("origin rejected")
	errCSRF       = errors.New("CSRF rejected")
	errLoginProof = errors.New("invalid login proof")
	errTicket     = errors.New("invalid ticket")
	errChange     = errors.New("password change required")
)

type problem struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func describe(err error) problem {
	is := func(e error) bool { return errors.Is(err, e) }
	var exit *linux.ExecError
	var mismatch *linux.FirewallMismatch
	var limited *remote.RateLimitError
	switch {
	case is(alerts.ErrInvalid):
		return problem{400, "alert_input", "请检查告警阈值、连续次数和维护静默时长"}
	case is(identity.ErrSnippet):
		return problem{400, "snippet", "仅可保存单行命令，请检查长度并移除控制字符和隐藏符号"}
	case is(identity.ErrSnippetLimit):
		return problem{409, "snippet_limit", "每个账号最多保存 64 条个人命令"}
	case is(identity.ErrWorkspace):
		return problem{400, "layout", "请检查工作区名称和布局，最多 8 个标签、同一节点最多 4 个"}
	case is(identity.ErrLayoutCount):
		return problem{409, "layout_limit", "每个账号最多保存 12 个工作区"}
	case is(identity.ErrMFAPolicy):
		return problem{403, "mfa_policy", "平台策略要求此账号绑定两步验证"}
	case is(identity.ErrAuthenticator):
		return problem{401, "authenticator", "请输入验证器最新的 6 位动态口令。已使用的口令需等下一轮刷新"}
	case is(errLoginProof):
		return problem{403, "login_proof", "登录安全验证已失效，请重新提交"}
	case is(identity.ErrAuth):
		return problem{401, "login_failed", "账号、密码或动态口令不正确"}
	case is(identity.ErrMFA):
		return problem{401, "mfa_required", "请输入动态口令或一次性恢复码"}
	case is(identity.ErrExpired):
		return problem{401, "expired", "会话已结束，请重新登录"}
	case is(identity.ErrDenied):
		return problem{403, "denied", "没有执行此操作的权限"}
	case is(errApproval):
		return problem{403, "approval", "本次写入尚未确认或确认已失效，请重新核对目标和操作"}
	case is(identity.ErrProof):
		return problem{403, "verify", "请再次验证身份后继续"}
	case is(errChange):
		return problem{403, "change_password", "首次登录需要修改临时密码"}
	case is(errOrigin):
		return problem{403, "origin", "仅允许从 Portal 的 HTTPS 入口访问"}
	case is(errCSRF):
		return problem{403, "csrf", "请求校验失败，请刷新页面重试"}
	case is(errResumeWait):
		return problem{409, "resume_wait", "上一条终端连接正在断开，请稍后重试"}
	case is(errResumeGone):
		return problem{410, "resume_gone", "无法恢复原终端，会话已结束或断线保护已过期"}
	case is(errTicket):
		return problem{403, "ticket", "终端连接凭据已过期或已使用"}
	case is(identity.ErrBusy):
		return problem{429, "rate_limited", "尝试过于频繁，请稍后再试"}
	case is(identity.ErrPassword):
		return problem{400, "password", "请设置至少 15 个字符的新密码，避免重复字符或沿用旧密码"}
	case is(identity.ErrName):
		return problem{400, "account_name", "账号名须以英文字母开头，共 2 至 40 个字符，可使用英文字母、数字、点、下划线和连字符"}
	case is(identity.ErrNameSame):
		return problem{400, "account_name_unchanged", "请输入与当前不同的账号名"}
	case is(identity.ErrNameTaken):
		return problem{409, "account_name_taken", "此账号名已被使用，请更换名称"}
	case is(identity.ErrExpiry):
		return problem{400, "expiry", "请选择将来的期限，取消原有期限须明确确认，管理员仅支持长期访问"}
	case is(identity.ErrProfile):
		return problem{400, "profile", "请检查账号格式、角色和节点授权范围"}
	case is(identity.ErrEnrollment):
		return problem{400, "enrollment", "动态口令错误或绑定已过期，请检查设备时间"}
	case is(identity.ErrSelf):
		return problem{400, "self", "不能修改自己的角色或停用自己"}
	case is(store.ErrCheckpoint):
		return problem{400, "checkpoint", "无法识别检查点，请选择 Portal 导出的完整检查点 JSON 文件"}
	case is(store.ErrBehind):
		return problem{409, "audit_behind", "当前审计链短于独立保存的检查点。请核对实例和备份恢复记录"}
	case is(store.ErrMismatch):
		return problem{409, "audit_mismatch", "同一序号的签名不匹配。请保留当前数据与检查点，核对实例和审计历史"}
	case is(store.ErrOutsideWindow):
		return problem{409, "audit_window", "检查点早于当前保留范围，无法判断历史连续性。请使用更新的可信检查点"}
	case is(store.ErrChain):
		return problem{500, "audit_integrity", "审计链校验失败，请联系平台主机管理员并保留现场"}
	case is(store.ErrNotFound):
		return problem{404, "not_found", "记录不存在或已被移除"}
	case is(store.ErrConflict), is(remote.ErrRevision), is(linux.ErrChanged):
		return problem{409, "conflict", "记录已存在或内容已变化，请刷新后重试"}
	case is(inventory.ErrDetails):
		return problem{400, "host_details", "请检查节点名称、分组、标签和备注"}
	case is(inventory.ErrRebind):
		return problem{400, "rebind", "目标或主机指纹已更改，必须重新提供 SSH 凭据"}
	case is(inventory.ErrDuplicate):
		return problem{409, "duplicate", "节点名称或 SSH 连接地址与账号组合已存在"}
	case is(inventory.ErrMaxHosts):
		return problem{409, "inventory_limit", "已达到节点数量上限"}
	case is(inventory.ErrDisabled):
		return problem{409, "disabled", "节点已暂停，请先恢复连接"}
	case is(remote.ErrTarget):
		return problem{400, "target", "请检查 SSH 地址、端口与登录用户"}
	case is(remote.ErrForbidden):
		return problem{403, "network_policy", "目标地址不在平台允许的 SSH 网段内"}
	case is(remote.ErrCredential):
		return problem{400, "credential", "SSH 凭据格式或私钥口令无效"}
	case is(remote.ErrKey):
		return problem{409, "host_key", "主机指纹不匹配。已阻止连接，请通过独立渠道核实"}
	case is(remote.ErrWeakKey):
		return problem{422, "weak_key", "密钥类型或强度不受支持，请换用现代 SSH 密钥"}
	case is(remote.ErrAuth):
		return problem{422, "ssh_auth", "SSH 认证失败，请检查账号、凭据和登录策略"}
	case is(remote.ErrConnect):
		return problem{502, "connect", "SSH 连接失败，请检查网络、端口和服务状态"}
	case is(remote.ErrSFTP):
		return problem{422, "sftp", "节点未启用 SFTP 子系统或拒绝访问"}
	case errors.As(err, &limited):
		return problem{429, "ssh_rate_limit", "节点或平台的 SSH 操作过于频繁，请在 " + strconv.Itoa(limited.Seconds()) + " 秒后重试"}
	case is(remote.ErrBusy):
		return problem{429, "busy", "当前任务较多，请稍后再试"}
	case is(remote.ErrTimeout), is(context.DeadlineExceeded), is(linux.ErrTimeout):
		return problem{504, "timeout", "操作超时，请核实节点实际状态后再试"}
	case is(context.Canceled):
		return problem{409, "canceled", "操作已取消或连接已关闭"}
	case is(remote.ErrLimit):
		return problem{413, "output_limit", "返回的数据过多，请缩小查询范围"}
	case is(linux.ErrTooLarge):
		return problem{413, "size", "超出文件、目录条目或请求大小限制"}
	case is(linux.ErrProcessChanged):
		return problem{409, "process_changed", "进程已退出或 PID 已被复用，请返回列表重新选择"}
	case is(linux.ErrMissing):
		return problem{404, "missing", "节点上的目标资源不存在"}
	case is(linux.ErrSpecialMode):
		return problem{403, "special_mode", "对象带有 sticky、setuid 或 setgid 特殊权限，不能在此修改权限或替换内容"}
	case is(linux.ErrAttributes):
		return problem{403, "attributes", "无法确认临时文件的权限或属主，已停止发布。请检查节点的 SFTP 支持和目录权限"}
	case is(linux.ErrRuleScope):
		return problem{409, "rule_scope", "已有规则的策略或端口范围与本次变更冲突，无法精确操作。请先核对防火墙原始输出"}
	case is(linux.ErrProtected):
		return problem{403, "protected", "为保护系统或管理连接，已阻止此操作"}
	case is(linux.ErrPermission):
		return problem{403, "permission", "SSH 账号缺少所需的系统权限"}
	case is(linux.ErrUnsupported):
		return problem{422, "unsupported", "节点缺少此功能需要的系统工具或服务"}
	case is(linux.ErrFormat):
		return problem{422, "format", "节点返回的系统数据格式无法识别"}
	case errors.As(err, &mismatch):
		presence := func(exists bool) string {
			if exists {
				return "存在"
			}
			return "不存在"
		}
		return problem{502, "partial", "firewalld 变更未能确认完成。回读端口规则 · 运行时" + presence(mismatch.Runtime) + "，永久配置" + presence(mismatch.Permanent) + "。未自动回滚，请核对后再操作"}
	case is(linux.ErrUncertain):
		return problem{502, "uncertain", "写入结果待核实，节点可能已变更。请先刷新并核对目标，不要直接重试"}
	case is(linux.ErrPartial):
		return problem{502, "partial", "操作未完全生效，请手动核对远程配置"}
	case is(linux.ErrBinary):
		return problem{422, "binary", "仅支持 UTF-8 文本，请下载此文件查看"}
	case is(linux.ErrExists):
		return problem{409, "exists", "目标已存在，请更换名称或检查现有规则"}
	case is(linux.ErrVerification):
		return problem{409, "verification", "文件内容校验失败，未发布文件"}
	case is(linux.ErrFileOperation):
		return problem{422, "file", "文件操作失败，请检查目录、权限、空间或文件占用"}
	case is(linux.ErrInput), is(errInput):
		return problem{400, "invalid", "参数无效，请检查输入内容"}
	case errors.As(err, &exit):
		return problem{422, "command", "节点未能完成操作，请检查系统状态和权限"}
	default:
		return problem{500, "internal", "平台内部错误，请检查平台主机日志"}
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "response encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}

func reject(w http.ResponseWriter, err error) {
	p := describe(err)
	if p.Status == 500 {
		slog.Error("request failed", "category", p.Code, "error", safeError(err))
	}
	if p.Status == 429 {
		seconds := 30
		var limited *remote.RateLimitError
		if errors.As(err, &limited) {
			seconds = limited.Seconds()
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
	}
	writeJSON(w, p.Status, p)
}

func safeError(err error) string {
	if errors.Is(err, store.ErrChain) {
		return "audit_integrity"
	}
	if errors.Is(err, store.ErrSchema) {
		return "invalid_state"
	}
	return "internal"
}
