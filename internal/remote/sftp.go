package remote

import (
	"context"
	"io"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"portal/internal/linux"
)

// Each operation gets a separate protocol budget, handle namespace and
// cancellation boundary, even for two transfers on the same SSH transport.
func (t *Tools) sftp(ctx context.Context, transfer bool, change linux.Change, fn func(*sftp.Client) error) error {
	if !t.busy.CompareAndSwap(false, true) {
		return ErrBusy
	}
	defer t.busy.Store(false)
	t.previous = linux.Command{}
	if err := t.ctx.Err(); err != nil {
		return err
	}
	if change != (linux.Change{}) {
		if err := t.authorize(change); err != nil {
			return err
		}
	}
	limit, timeout := int64(linux.ProtocolLimit), 40*time.Second
	if transfer {
		limit += linux.MaxTransfer
		timeout = 15 * time.Minute
	}
	ctx, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	return t.link.conn.session(ctx, func(session *ssh.Session, cancel context.CancelCauseFunc) error {
		input, err := session.StdinPipe()
		if err != nil {
			return ErrConnect
		}
		output, err := session.StdoutPipe()
		if err != nil {
			return ErrConnect
		}
		// RequestSubsystem doesn't start the Session.Run copy goroutines.
		stderr, err := session.StderrPipe()
		if err != nil {
			return ErrConnect
		}
		go io.Copy(&boundedOutput{io.Discard, stderrLimit, cancel}, stderr)
		if err := session.RequestSubsystem("sftp"); err != nil {
			return ErrSFTP
		}
		reader := &io.LimitedReader{R: output, N: limit}
		client, err := sftp.NewClientPipe(reader, input, sftp.MaxConcurrentRequestsPerFile(8), sftp.UseConcurrentWrites(true))
		if err != nil {
			return ErrSFTP
		}
		defer client.Close()
		return fn(client)
	})
}

func (t *Tools) Directory(path string) (d linux.Directory, err error) {
	err = t.sftp(t.ctx, false, linux.Change{}, func(c *sftp.Client) error {
		var e error
		d, e = linux.DirectoryList(t.ctx, c, path)
		return e
	})
	return
}

func (t *Tools) ReadText(path string) (file linux.TextFile, err error) {
	err = t.sftp(t.ctx, false, linux.Change{}, func(c *sftp.Client) error {
		var e error
		file, e = linux.ReadText(c, path)
		return e
	})
	return
}

func (t *Tools) ChangeFile(a linux.FileChange) error {
	if err := a.Validate(); err != nil {
		return err
	}
	return t.sftp(t.ctx, false, a.Change(), func(c *sftp.Client) error { return linux.ChangeFile(c, a) })
}

func (t *Tools) Upload(path string, r io.Reader, size int64, expected string) (sum string, err error) {
	err = t.sftp(t.ctx, true, linux.Change{Action: "file.upload", Resource: path}, func(c *sftp.Client) error {
		var e error
		sum, e = linux.UploadVerified(t.ctx, c, path, r, size, expected)
		return e
	})
	return
}

func (t *Tools) Checksum(path, version string) (sum linux.Checksum, err error) {
	err = t.sftp(t.ctx, true, linux.Change{}, func(c *sftp.Client) error {
		var e error
		sum, e = linux.FileChecksum(t.ctx, c, path, version)
		return e
	})
	return
}

func (t *Tools) Download(path string, write func(linux.FileInfo, io.Reader) error) error {
	return t.sftp(t.ctx, true, linux.Change{}, func(c *sftp.Client) error { return linux.Download(c, path, write) })
}

// Relay binds both channels to both leases. Revoking either host must
// interrupt a blocked read or write on the other side as well.
func (t *Tools) Relay(dst *Tools, from, to, version string, report linux.RelayProgress) (sum string, err error) {
	if t == dst || t.link == dst.link {
		return "", linux.ErrInput
	}
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	stop := context.AfterFunc(dst.ctx, cancel)
	defer stop()
	err = t.sftp(ctx, true, linux.Change{}, func(source *sftp.Client) error {
		return dst.sftp(ctx, true, linux.Change{Action: "file.relay", Resource: to}, func(dest *sftp.Client) error {
			var e error
			sum, e = linux.Relay(ctx, source, dest, from, to, version, report)
			return e
		})
	})
	return
}
