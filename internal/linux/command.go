// Package linux implements a closed set of Linux operations. Only the
// transport prepares a Command, immediately before opening an SSH channel.
package linux

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInput       = errors.New("invalid Linux operation argument")
	ErrFormat      = errors.New("unexpected Linux command output")
	ErrUnsupported = errors.New("required Linux tool is unavailable")
	ErrProtected   = errors.New("protected system resource")
	ErrChanged     = errors.New("remote state changed")
	ErrPartial     = errors.New("operation could not be completed")
	ErrUncertain   = errors.New("remote result needs verification")
	ErrPermission  = errors.New("remote permissions are insufficient")
	ErrMissing     = errors.New("remote item does not exist")
	ErrTimeout     = errors.New("remote operation timed out")
)

// Command is immutable and comparable. It contains neither shell source nor
// an arbitrary input stream. Its zero value and unknown operations fail closed.
type Command struct {
	op   opcode
	argc int
	args [6]string
}

type opcode uint8

const (
	metrics opcode = iota + 1
	services
	serviceInfo
	serviceChange
	processes
	processInfo
	systemLog
	journal
	diskUsage
	largeFiles
	security
	securityProbe
	network
	jailChange
	firewall
	changeUFW
	changeFirewalld
	opcodeCount
)

func command(op opcode, args ...string) Command {
	c := Command{op: op, argc: len(args)}
	copy(c.args[:], args)
	return c
}

type Runner interface {
	Run(Command) ([]byte, error)
}

// Change binds the operation admitted by the API to the exact action and
// resource sent over the wire. The zero value grants no write access.
type Change struct {
	Action   string
	Resource string
	// Extra approval data (e.g. version, digest, or management address)
	// must survive dispatch, but never be copied into an audit target.
	binding string
}

// Access describes the effect on the managed node, independent of HTTP
// method, workload, audit logging, or the presence of a request body.
type Access string

const (
	Read  Access = "read"
	Write Access = "write"
)

// Access is also checked for SFTP, where no shell Command is involved.
// A relay is a single approved change with a scoped read on its source.
func (c Change) Access() Access {
	if c == (Change{}) {
		return Read
	}
	if c.Resource == "" {
		return ""
	}
	switch c.Action {
	case "service.start", "service.stop", "service.restart", "service.reload", "service.enable", "service.disable",
		"jail.banip", "jail.unbanip", "jail.bantime", "jail.maxretry",
		"firewall.add", "firewall.remove",
		"file.mkdir", "file.create", "file.edit", "file.chmod", "file.rename", "file.delete", "file.upload":
		return Write
	case "file.relay":
		if strings.HasPrefix(c.binding, "from:") {
			return Read
		}
		if strings.HasPrefix(c.binding, "to:") {
			return Write
		}
	}
	return ""
}

// Workload is assigned by the catalogue, never by HTTP callers.
type Workload uint8

const (
	Query Workload = iota + 1
	Sample
	Inspection
	Scan
	Mutation
)

// Plan contains wire data and hard limits derived solely from the catalogue.
// A write must follow its live prerequisite on the same connection.
type Plan struct {
	Access       Access
	Workload     Workload
	Script       string
	Input        string
	Limit        int
	Timeout      time.Duration
	CacheTTL     time.Duration
	Change       Change
	Prerequisite Command
	Readback     Command
}

const preamble = `export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat PAGER=cat
unset ENV BASH_ENV CDPATH
umask 077
set -f
`

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// Only the static script and arity reach the login shell. Even paths with
// quotes, dollar signs or backticks go through stdin, one literal line per
// argument. Stop on truncated input before running any tool.
func program(script string, argc int) string {
	var b strings.Builder
	b.WriteString(preamble)
	for range argc {
		b.WriteString("IFS= read -r arg || exit 64\nset -- \"$@\" \"$arg\"\n")
	}
	b.WriteString("exec </dev/null\n")
	b.WriteString(script)
	return "exec /bin/sh -c " + quote(b.String()) + " portal"
}

// Build the entire shell program once, before any user input exists.
// Prepare takes a value copy and can only populate data and authorization
// fields. Argument count and the fixed stdin reader cannot drift apart.
type definition struct {
	argc int
	plan Plan
}

func fixed(access Access, argc int, script string, plan Plan) definition {
	plan.Access = access
	if plan.Timeout == 0 {
		plan.Timeout = 25 * time.Second
	}
	if plan.Limit == 0 {
		plan.Limit = 512 << 10
	}
	plan.Script = program(script, argc)
	return definition{argc, plan}
}

var catalogue = [opcodeCount]definition{
	metrics:         fixed(Read, 2, sampleScript, Plan{Workload: Sample, Timeout: 15 * time.Second}),
	services:        fixed(Read, 0, systemdCheck+serviceList, Plan{Workload: Query, Limit: 4 << 20, CacheTTL: 2 * time.Second}),
	serviceInfo:     fixed(Read, 1, systemdCheck+serviceDetails, Plan{Workload: Query, Limit: 256 << 10, CacheTTL: time.Second}),
	serviceChange:   fixed(Write, 2, systemdCheck+serviceWrite, Plan{Workload: Mutation, Limit: 64 << 10, Timeout: 90 * time.Second}),
	processes:       fixed(Read, 0, processList, Plan{Workload: Query, Limit: 4 << 20, CacheTTL: time.Second}),
	processInfo:     fixed(Read, 1, processDetail, Plan{Workload: Query, Limit: 16 << 10, Timeout: 15 * time.Second}),
	systemLog:       fixed(Read, 2, fileLogScript, Plan{Workload: Inspection, Limit: 4 << 20, Timeout: 30 * time.Second}),
	journal:         fixed(Read, 5, journalScript, Plan{Workload: Inspection, Limit: 4 << 20, Timeout: 30 * time.Second}),
	diskUsage:       fixed(Read, 1, duScript, Plan{Workload: Scan, Limit: 8 << 20, Timeout: 65 * time.Second}),
	largeFiles:      fixed(Read, 2, largeScript, Plan{Workload: Scan, Limit: 8 << 20, Timeout: 65 * time.Second}),
	security:        fixed(Read, 0, securityScript, Plan{Workload: Inspection}),
	network:         fixed(Read, 0, networkScript, Plan{Workload: Inspection, Limit: 8 << 20, Timeout: 22 * time.Second}),
	securityProbe:   fixed(Read, 0, probeScript, Plan{Workload: Inspection, Limit: 2 << 20, Timeout: 18 * time.Second}),
	jailChange:      fixed(Write, 3, jailWrite, Plan{Workload: Mutation, Limit: 4096, Timeout: 30 * time.Second}),
	firewall:        fixed(Read, 0, firewallRead, Plan{Workload: Inspection}),
	changeUFW:       fixed(Write, 6, ufwChange, Plan{Workload: Mutation, Limit: 64 << 10, Timeout: 40 * time.Second}),
	changeFirewalld: fixed(Write, 5, firewalldChange, Plan{Workload: Mutation, Limit: 64 << 10, Timeout: 40 * time.Second}),
}

func decimal(s string, low, high int64) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n >= low && n <= high && strconv.FormatInt(n, 10) == s
}

// Prepare validates again at the send boundary, independently of HTTP
// validation. The configured SSH port is supplied by the pinned transport.
func (c Command) Prepare(sshPort int) (Plan, error) {
	a, n := c.args, c.argc
	if c.op == 0 || c.op >= opcodeCount || n < 0 || n > len(a) || n != catalogue[c.op].argc {
		return Plan{}, ErrInput
	}
	for i, value := range a {
		if i >= n && value != "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return Plan{}, ErrInput
		}
	}
	p := catalogue[c.op].plan
	switch c.op {
	case services, processes, security, securityProbe, network, firewall:
		// Fixed, argument-free reads.
	case metrics:
		if !(a[0] == "initial" && a[1] == "" ||
			(a[0] == "delta" || a[0] == "fast") && bootIDPattern.MatchString(a[1])) {
			return Plan{}, ErrInput
		}
	case serviceInfo:
		if !serviceName(a[0]) {
			return Plan{}, ErrInput
		}
	case serviceChange:
		change := UnitAction{Name: a[1], Action: a[0]}
		if err := change.Validate(); err != nil {
			return Plan{}, err
		}
		p.Change, p.Prerequisite = change.Change(), command(serviceInfo, change.Name)
	case processInfo:
		if !decimal(a[0], 1, 1<<31-1) {
			return Plan{}, ErrInput
		}
	case systemLog:
		if a[0] != "system" && a[0] != "auth" || !decimal(a[1], 1, 1000) {
			return Plan{}, ErrInput
		}
	case journal:
		if !decimal(a[0], 1, 1000) || !decimal(a[1], 0, 7) ||
			a[3] != "kernel" && a[3] != "journal" || a[4] != "" && (a[3] != "journal" || !validUnit.MatchString(a[4])) {
			return Plan{}, ErrInput
		}
		since, ok := logWindow(a[2])
		if !ok {
			return Plan{}, ErrInput
		}
		a[2] = since
	case diskUsage, largeFiles:
		if !scanAllowed(a[0]) {
			return Plan{}, ErrInput
		}
		if c.op == largeFiles {
			if !decimal(a[1], 1, 1<<20) {
				return Plan{}, ErrInput
			}
			a[1] = strconv.FormatUint((number(a[1])<<20)-1, 10)
		}
	case jailChange:
		change := JailChange{Action: a[0], Value: a[1], Expected: a[2]}
		if err := change.Validate(); err != nil {
			return Plan{}, err
		}
		p.Change, p.Prerequisite = change.Change(""), command(security)
	case changeUFW, changeFirewalld:
		if sshPort < 1 || sshPort > 65535 {
			return Plan{}, ErrInput
		}
		change, err := c.firewallWrite(sshPort)
		if err != nil {
			return Plan{}, err
		}
		p.Change, p.Prerequisite = change.Change(), command(firewall)
		p.Readback = p.Prerequisite
	default:
		return Plan{}, ErrInput
	}
	if p.Change.Access() != p.Access || p.Script == "" {
		return Plan{}, ErrProtected
	}
	switch p.Access {
	case Read:
		if p.Workload < Query || p.Workload > Scan || p.Change != (Change{}) || p.Prerequisite != (Command{}) || p.Readback != (Command{}) {
			return Plan{}, ErrProtected
		}
	case Write:
		if p.Workload != Mutation || !p.Prerequisite.IsPreflight() || p.CacheTTL != 0 ||
			p.Readback != (Command{}) && p.Readback != p.Prerequisite {
			return Plan{}, ErrProtected
		}
	default:
		return Plan{}, ErrProtected
	}
	if n != 0 {
		p.Input = strings.Join(a[:n], "\n") + "\n"
	}
	return p, nil
}

func (c Command) IsPreflight() bool {
	return c.op == serviceInfo || c.op == security || c.op == firewall
}

// Confirm reconstructs the exact change allowed by a successful live read.
// The transport owns its copy of reply. A tool cannot substitute parsed
// values, use a stale version, or switch the zone or persistence flags.
// This only runs for validated write commands, never for ordinary reads.
func (c Command) Confirm(grant Change, reply []byte, port int) (Change, error) {
	switch c.op {
	case serviceChange:
		a := UnitAction{Action: c.args[0], Name: c.args[1]}
		unit, err := parseService(reply, a.Name)
		if err != nil {
			return Change{}, err
		}
		if err := a.check(unit); err != nil {
			return Change{}, err
		}
		change := a.Change()
		if !grant.MatchesPreview(change) {
			return Change{}, ErrProtected
		}
		if grant.binding != unit.version {
			return Change{}, ErrChanged
		}
		return grant, nil
	case jailChange:
		a := JailChange{Action: c.args[0], Value: c.args[1], Expected: c.args[2]}
		state, err := parseSecurity(reply)
		if err != nil {
			return Change{}, err
		}
		return a.Change(grant.binding), a.check(state, grant.binding)
	case changeUFW, changeFirewalld:
		a, err := c.firewallWrite(port)
		if err != nil {
			return Change{}, err
		}
		a.Version = grant.binding
		state, err := parseFirewall(reply)
		if err != nil {
			return Change{}, err
		}
		expected, err := a.resolve(state)
		if err != nil {
			return Change{}, err
		}
		if expected != c {
			return Change{}, ErrChanged
		}
		return a.Change(), nil
	default:
		return Change{}, ErrProtected
	}
}

func number(s string) uint64 {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

type ExecError struct{ Status int }

func (e *ExecError) Error() string { return "remote command failed" }

// Fixed scripts reserve distinct exit codes for conditions the UI can act on.
func moduleError(err error) error {
	var exit *ExecError
	if !errors.As(err, &exit) {
		return err
	}
	switch exit.Status {
	case 66:
		return ErrMissing
	case 73:
		return ErrChanged
	case 77:
		return ErrPermission
	case 78:
		return ErrProtected
	case 124, 137:
		return ErrTimeout
	case 127:
		return ErrUnsupported
	default:
		return err
	}
}
