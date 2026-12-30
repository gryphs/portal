// Package sshtest supplies a loopback-only SSH server for protocol tests.
// Commands are dispatched to test callbacks and never executed by a shell.
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const Password = "test-only-random-fixture-password"

type ExecFunc func(command string, in io.Reader, out, stderr io.Writer) uint32

type Server struct {
	Port           int
	Fingerprint    string
	PrivateKey     string
	EncryptedKey   string
	AuthRequests   atomic.Int64
	Connections    atomic.Int64
	Globals        atomic.Int64
	Execs          atomic.Int64
	Subsystems     atomic.Int64
	RefuseSessions atomic.Bool
	Shells         atomic.Int64
	Resizes        atomic.Int64
	prompt         string
	exec           ExecFunc
	files          sftp.Handlers
	mu             sync.Mutex
	conns          map[net.Conn]bool
	wg             sync.WaitGroup
}

func Signer(t testing.TB) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer, key
}

func New(t testing.TB, exec ExecFunc) *Server {
	t.Helper()
	return WithPrompt(t, exec, "fixture$ ")
}

func WithPrompt(t testing.TB, exec ExecFunc, prompt string) *Server {
	t.Helper()
	host, _ := Signer(t)
	user, key := Signer(t)
	private, err := ssh.MarshalPrivateKey(key, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(key, "fixture", []byte(Password))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Port:        listener.Addr().(*net.TCPAddr).Port,
		Fingerprint: ssh.FingerprintSHA256(host.PublicKey()),
		PrivateKey:  string(pem.EncodeToMemory(private)), EncryptedKey: string(pem.EncodeToMemory(encrypted)),
		prompt: prompt, exec: exec, files: sftp.InMemHandler(), conns: map[net.Conn]bool{},
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.AuthRequests.Add(1)
			if m.User() == "root" && string(p) == Password {
				return nil, nil
			}
			return nil, errors.New("invalid login")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.AuthRequests.Add(1)
			if m.User() == "root" && bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
				return nil, nil
			}
			return nil, errors.New("invalid key")
		},
	}
	config.AddHostKey(host)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[conn] = true
			s.mu.Unlock()
			s.Connections.Add(1)
			s.wg.Go(func() {
				defer func() { conn.Close(); s.mu.Lock(); delete(s.conns, conn); s.mu.Unlock() }()
				c, chans, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				defer c.Close()
				go func() {
					for req := range requests {
						s.Globals.Add(1)
						if req.WantReply {
							req.Reply(false, nil)
						}
					}
				}()
				for ch := range chans {
					if ch.ChannelType() != "session" {
						ch.Reject(ssh.UnknownChannelType, "session only")
						continue
					}
					if s.RefuseSessions.Load() {
						ch.Reject(ssh.ResourceShortage, "no capacity")
						continue
					}
					stream, reqs, err := ch.Accept()
					if err == nil {
						s.wg.Go(func() { s.serve(stream, reqs) })
					}
				}
			})
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
		s.Disconnect()
		s.wg.Wait()
	})
	return s
}

// Disconnect drops established peers while keeping the fixture available for
// a subsequent, independently authenticated operation.
func (s *Server) Disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.conns {
		conn.Close()
	}
}

func (s *Server) serve(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	var started bool
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			req.Reply(true, nil)
		case "window-change":
			s.Resizes.Add(1)
			req.Reply(true, nil)
		case "shell":
			if started {
				req.Reply(false, nil)
				continue
			}
			started = true
			s.Shells.Add(1)
			req.Reply(true, nil)
			s.wg.Go(func() {
				defer s.Shells.Add(-1)
				defer ch.Close()
				io.WriteString(ch, s.prompt)
				io.Copy(ch, ch)
			})
		case "exec":
			var payload struct{ Command string }
			if started || s.exec == nil || ssh.Unmarshal(req.Payload, &payload) != nil {
				req.Reply(false, nil)
				continue
			}
			started = true
			req.Reply(true, nil)
			s.Execs.Add(1)
			status := s.exec(payload.Command, ch, ch, ch.Stderr())
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			return
		case "subsystem":
			var payload struct{ Name string }
			if started || ssh.Unmarshal(req.Payload, &payload) != nil || payload.Name != "sftp" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			s.Subsystems.Add(1)
			fs := sftp.NewRequestServer(ch, s.files)
			fs.Serve()
			fs.Close()
			return
		default:
			req.Reply(false, nil)
		}
	}
}
