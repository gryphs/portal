package remote

import (
	"bytes"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

type ExecError struct{ Status int }

func (e *ExecError) Error() string { return "remote command failed" }

type boundedOutput struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	remaining := b.limit - b.buf.Len()
	if len(p) > remaining {
		b.exceeded = true
	}
	b.buf.Write(p[:min(remaining, len(p))])
	return len(p), nil
}

// Run executes commands supplied by the internal Linux modules. stderr is
// drained but never forwarded into error messages, logs or audit records.
func (c *Connection) Run(command string, stdin io.Reader, limit int) ([]byte, error) {
	if limit < 0 || limit > 16<<20 {
		return nil, ErrLimit
	}
	s, err := c.NewSession()
	if err != nil {
		return nil, ErrConnect
	}
	defer s.Close()
	out := &boundedOutput{limit: limit}
	s.Stdin = stdin
	s.Stdout = out
	s.Stderr = io.Discard
	err = s.Run(command)
	if out.exceeded {
		return nil, ErrLimit
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			return nil, &ExecError{Status: exit.ExitStatus()}
		}
		return nil, ErrConnect
	}
	return out.buf.Bytes(), nil
}
