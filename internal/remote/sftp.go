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
func (t *Tools) sftp(ctx context.Context, access linux.Access, transfer bool, change linux.Change, fn func(*sftp.Client) error) error {
	if t == nil || t.leaseState == nil || (access != linux.Read && access != linux.Write) || access != change.Access() {
		return linux.ErrProtected
	}
	if !t.mu.TryLock() {
		return ErrBusy
	}
	defer t.mu.Unlock()
	t.previous, t.reply, t.readback = linux.Command{}, nil, linux.Command{}
	if err := t.ctx.Err(); err != nil {
		return err
	}
	if change != (linux.Change{}) {
		if err := t.authorize(change); err != nil {
			return err
		}
	}
	limit, timeout, kind := int64(linux.ProtocolLimit), 40*time.Second, query
	if transfer {
		limit += linux.MaxTransfer
		timeout = 15 * time.Minute
		kind = fileTransfer
	} else if access == linux.Write {
		kind = fileWrite
	}
	slot, err := t.link.pool.limits.admit(t.link.target.Network(), kind)
	if err != nil {
		return err
	}
	defer slot.release()
	ctx, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	return t.link.conn.session(ctx, func(live context.Context, session *ssh.Session, cancel context.CancelCauseFunc) error {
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
		setup := time.AfterFunc(HandshakeTimeout, func() { cancel(ErrTimeout) })
		defer setup.Stop()
		if err := session.RequestSubsystem("sftp"); err != nil {
			return ErrSFTP
		}
		stream := &sftpStream{
			ctx: live, slot: slot, cancel: cancel,
			reader: io.LimitedReader{R: output, N: limit}, WriteCloser: input,
		}
		client, err := sftp.NewClientPipe(stream, stream, sftp.MaxConcurrentRequestsPerFile(8), sftp.UseConcurrentWrites(true))
		if err != nil {
			return ErrSFTP
		}
		defer client.Close()
		if !setup.Stop() || live.Err() != nil {
			return ErrTimeout
		}
		if access == linux.Write {
			t.started.Store(true)
		}
		return fn(client)
	})
}

func (t *Tools) Directory(path string) (d linux.Directory, err error) {
	err = t.sftp(t.ctx, linux.Read, false, linux.Change{}, func(c *sftp.Client) error {
		var e error
		d, e = linux.DirectoryList(t.ctx, c, path)
		return e
	})
	return
}

func (t *Tools) ReadText(path string) (file linux.TextFile, err error) {
	err = t.sftp(t.ctx, linux.Read, false, linux.Change{}, func(c *sftp.Client) error {
		var e error
		file, e = linux.ReadText(c, path)
		return e
	})
	return
}

func (t *Tools) InspectFileChange(a linux.FileChange) (info linux.FileInfo, err error) {
	if err := a.Validate(); err != nil {
		return info, err
	}
	err = t.sftp(t.ctx, linux.Read, false, linux.Change{}, func(c *sftp.Client) error {
		var e error
		info, e = linux.InspectFileChange(c, a)
		return e
	})
	return
}

func (t *Tools) ChangeFile(a linux.FileChange) error {
	if err := a.Validate(); err != nil {
		return err
	}
	return t.sftp(t.ctx, linux.Write, false, a.Change(), func(c *sftp.Client) error { return linux.ChangeFile(c, a) })
}

func (t *Tools) Upload(path string, r io.Reader, size int64, expected string) (sum string, err error) {
	if !linux.IsSHA256(expected) {
		return "", linux.ErrProtected
	}
	err = t.sftp(t.ctx, linux.Write, true, linux.UploadChange(path, size, expected), func(c *sftp.Client) error {
		var e error
		sum, e = linux.UploadVerified(t.ctx, c, path, r, size, expected)
		return e
	})
	return
}

func (t *Tools) Checksum(path, version string) (sum linux.Checksum, err error) {
	err = t.sftp(t.ctx, linux.Read, true, linux.Change{}, func(c *sftp.Client) error {
		var e error
		sum, e = linux.FileChecksum(t.ctx, c, path, version)
		return e
	})
	return
}

func (t *Tools) Download(path string, write func(linux.FileInfo, io.Reader) error) error {
	return t.sftp(t.ctx, linux.Read, true, linux.Change{}, func(c *sftp.Client) error { return linux.Download(c, path, write) })
}

// Relay binds both channels to both leases. Revoking either host must
// interrupt a blocked read or write on the other side as well.
func (t *Tools) Relay(dst *Tools, from, to, version string, report linux.RelayProgress) (sum string, err error) {
	if t == nil || dst == nil || t.link == nil || dst.link == nil || t.link == dst.link {
		return "", linux.ErrInput
	}
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	stop := context.AfterFunc(dst.ctx, cancel)
	defer stop()
	srcGrant, dstGrant := linux.RelayChanges(from, to, version)
	if t.change != srcGrant || dst.change != dstGrant {
		return "", linux.ErrProtected
	}
	err = t.sftp(ctx, linux.Read, true, srcGrant, func(source *sftp.Client) error {
		return dst.sftp(ctx, linux.Write, true, dstGrant, func(dest *sftp.Client) error {
			t.started.Store(true) // The destination may now have received a write.
			var e error
			sum, e = linux.Relay(ctx, source, dest, from, to, version, report)
			return e
		})
	})
	return
}

// Pace the SFTP protocol stream, so directory replies, upload verification
// and both ends of a relay are covered even when io.Copy uses a fast path.
type sftpStream struct {
	io.WriteCloser
	reader io.LimitedReader
	ctx    context.Context
	cancel context.CancelCauseFunc
	slot   *permit
}

const streamChunk = 64 << 10

func (s *sftpStream) Read(b []byte) (int, error) {
	if s.reader.N <= 0 {
		s.cancel(ErrLimit)
		return 0, ErrLimit
	}
	n, err := s.reader.Read(b[:min(len(b), streamChunk)])
	if n > 0 {
		if wait := s.slot.wait(s.ctx, n); wait != nil {
			s.cancel(wait)
			return 0, wait
		}
	}
	return n, err
}

func (s *sftpStream) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		part := b[:min(len(b), streamChunk)]
		if err := s.slot.wait(s.ctx, len(part)); err != nil {
			s.cancel(err)
			return written, err
		}
		n, err := s.WriteCloser.Write(part)
		written += n
		if err != nil {
			return written, err
		}
		if n != len(part) {
			return written, io.ErrShortWrite
		}
		b = b[n:]
	}
	return written, nil
}
