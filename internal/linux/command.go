// Package linux implements typed Linux operations using fixed scripts, with
// validated parameters passed as positional arguments. It exposes no generic
// "execute this string" API to the browser.
package linux

import (
	"errors"
	"io"
	"strconv"
	"strings"

	"portal/internal/remote"
)

var (
	ErrInput       = errors.New("invalid Linux operation argument")
	ErrFormat      = errors.New("unexpected Linux command output")
	ErrUnsupported = errors.New("required Linux tool is unavailable")
	ErrProtected   = errors.New("protected system resource")
	ErrChanged     = errors.New("remote state changed")
	ErrPartial     = errors.New("operation could not be completed")
)

type Runner interface {
	Run(command string, stdin io.Reader, limit int) ([]byte, error)
}

const preamble = `export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat PAGER=cat
umask 077
`

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func command(script string, args ...string) string {
	var b strings.Builder
	b.WriteString("exec /bin/sh -c ")
	b.WriteString(quote(preamble + script))
	b.WriteString(" portal")
	for _, arg := range args {
		b.WriteByte(' ')
		b.WriteString(quote(arg))
	}
	return b.String()
}

func number(s string) uint64 {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

var (
	ErrPermission = errors.New("remote permissions are insufficient")
	ErrMissing    = errors.New("remote item does not exist")
	ErrTimeout    = errors.New("remote operation timed out")
)

// Fixed scripts reserve distinct exit codes for conditions the UI can act on.
func moduleError(err error) error {
	var exit *remote.ExecError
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
	case 124, 137:
		return ErrTimeout
	case 127:
		return ErrUnsupported
	default:
		return err
	}
}
