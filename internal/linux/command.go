// Package linux implements a closed set of Linux operations. Only the
// transport compiles a Command, immediately before opening an SSH channel.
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
	ErrPermission  = errors.New("remote permissions are insufficient")
	ErrMissing     = errors.New("remote item does not exist")
	ErrTimeout     = errors.New("remote operation timed out")
)

// Command is immutable and comparable. It contains neither shell source nor
// an arbitrary input stream. Its zero value and unknown operations fail closed.
type Command struct {
	op   opcode
	argc int
	args [5]string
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
	jailChange
	firewall
	changeUFW
	changeFirewalld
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

// Workload is assigned by the catalogue, never by HTTP callers.
type Workload uint8

const (
	Query Workload = iota
	Sample
	Inspection
	Scan
)

// Plan contains wire data and hard limits derived solely from the catalogue.
// A write must follow its live prerequisite on the same connection.
type Plan struct {
	Workload     Workload
	Script       string
	Input        string
	Limit        int
	Timeout      time.Duration
	CacheTTL     time.Duration
	Change       Change
	Prerequisite Command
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

func decimal(s string, low, high int64) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n >= low && n <= high && strconv.FormatInt(n, 10) == s
}

// Prepare validates again at the send boundary, independently of HTTP
// validation. The configured SSH port is supplied by the pinned transport.
func (c Command) Prepare(sshPort int) (Plan, error) {
	a, n := c.args, c.argc
	if n < 0 || n > len(a) {
		return Plan{}, ErrInput
	}
	for i, value := range a {
		if i >= n && value != "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return Plan{}, ErrInput
		}
	}
	var script string
	p := Plan{Timeout: 25 * time.Second, Limit: 512 << 10}
	switch c.op {
	case metrics:
		p.Workload = Sample
		if n != 2 || !(a[0] == "initial" && a[1] == "" ||
			(a[0] == "delta" || a[0] == "fast") && bootIDPattern.MatchString(a[1])) {
			return Plan{}, ErrInput
		}
		script, p.Timeout = sampleScript, 15*time.Second
	case services:
		if n != 0 {
			return Plan{}, ErrInput
		}
		script, p.Limit, p.CacheTTL = systemdCheck+serviceList, 4<<20, 2*time.Second
	case serviceInfo:
		if n != 1 || !serviceName(a[0]) {
			return Plan{}, ErrInput
		}
		script, p.Limit, p.CacheTTL = systemdCheck+serviceDetails, 256<<10, time.Second
	case serviceChange:
		if n != 2 {
			return Plan{}, ErrInput
		}
		change := UnitAction{Name: a[1], Action: a[0]}
		if err := change.Validate(); err != nil {
			return Plan{}, err
		}
		script, p.Limit, p.Timeout = systemdCheck+serviceWrite, 64<<10, 90*time.Second
		p.Change, p.Prerequisite = change.Change(), command(serviceInfo, change.Name)
	case processes:
		if n != 0 {
			return Plan{}, ErrInput
		}
		script, p.Limit, p.CacheTTL = processList, 4<<20, time.Second
	case processInfo:
		if n != 1 || !decimal(a[0], 1, 1<<31-1) {
			return Plan{}, ErrInput
		}
		script, p.Limit, p.Timeout = processDetail, 16<<10, 15*time.Second
	case systemLog:
		p.Workload = Inspection
		if n != 2 || a[0] != "system" && a[0] != "auth" || !decimal(a[1], 1, 1000) {
			return Plan{}, ErrInput
		}
		script, p.Limit, p.Timeout = fileLogScript, 4<<20, 30*time.Second
	case journal:
		p.Workload = Inspection
		if n != 5 || !decimal(a[0], 1, 1000) || !decimal(a[1], 0, 7) ||
			a[3] != "kernel" && a[3] != "journal" || a[4] != "" && (a[3] != "journal" || !validUnit.MatchString(a[4])) {
			return Plan{}, ErrInput
		}
		since, ok := logWindow(a[2])
		if !ok {
			return Plan{}, ErrInput
		}
		a[2] = since
		script, p.Limit, p.Timeout = journalScript, 4<<20, 30*time.Second
	case diskUsage, largeFiles:
		p.Workload = Scan
		if !scanAllowed(a[0]) {
			return Plan{}, ErrInput
		}
		if c.op == diskUsage && n == 1 {
			script = duScript
		} else if c.op == largeFiles && n == 2 && decimal(a[1], 1, 1<<20) {
			script = largeScript
			a[1] = strconv.FormatUint((number(a[1])<<20)-1, 10)
		} else {
			return Plan{}, ErrInput
		}
		p.Limit, p.Timeout = 8<<20, 65*time.Second
	case security:
		p.Workload = Inspection
		if n != 0 {
			return Plan{}, ErrInput
		}
		script = securityScript
	case jailChange:
		if n != 2 {
			return Plan{}, ErrInput
		}
		change := JailChange{Action: a[0], Value: a[1]}
		if err := change.Validate(); err != nil {
			return Plan{}, err
		}
		script, p.Limit, p.Timeout = jailWrite, 4096, 30*time.Second
		p.Change, p.Prerequisite = change.Change(""), command(security)
	case firewall:
		p.Workload = Inspection
		if n != 0 {
			return Plan{}, ErrInput
		}
		script = firewallRead
	case changeUFW, changeFirewalld:
		if n != 5 || sshPort < 1 || sshPort > 65535 {
			return Plan{}, ErrInput
		}
		change, err := c.firewallWrite(sshPort)
		if err != nil {
			return Plan{}, err
		}
		script = ufwChange
		if c.op == changeFirewalld {
			script = firewalldChange
		}
		p.Limit, p.Timeout = 64<<10, 40*time.Second
		p.Change, p.Prerequisite = change.Change(), command(firewall)
	default:
		return Plan{}, ErrInput
	}
	p.Script = program(script, n)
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
		return a.Change(), a.check(unit)
	case jailChange:
		a := JailChange{Action: c.args[0], Value: c.args[1]}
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
