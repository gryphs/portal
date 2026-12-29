package remote

import (
	"context"
	"crypto/rsa"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const HandshakeTimeout = 10 * time.Second

type Credential struct {
	Mode       string `json:"mode"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"privateKey,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

type KeyInfo struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

type Connection struct {
	// LoginKey describes the authenticated SSH user key, distinct from the host key.
	LoginKey *KeyInfo
	Revision uint64
	*ssh.Client
	Socket net.Conn
}

type Dialer struct {
	Policy  Policy
	Timeout time.Duration
}

var (
	errProbed          = errors.New("host public key captured")
	fingerprintPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

func strongKey(key ssh.PublicKey) bool {
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	if k, ok := key.(ssh.CryptoPublicKey); ok {
		if r, ok := k.CryptoPublicKey().(*rsa.PublicKey); ok {
			return r.N.BitLen() >= 2048
		}
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return true
	}
	return false
}

func (c Credential) auth(public *KeyInfo) (ssh.AuthMethod, func() bool, func(), error) {
	used := false
	wasUsed := func() bool { return used }
	switch c.Mode {
	case "password":
		if len(c.Password) == 0 || len(c.Password) > 4096 || c.PrivateKey != "" || c.Passphrase != "" {
			return nil, nil, nil, ErrCredential
		}
		pwd := c.Password
		return ssh.PasswordCallback(func() (string, error) {
			used = true
			return pwd, nil
		}), wasUsed, func() { pwd = "" }, nil
	case "key":
		if c.Password != "" || len(c.PrivateKey) == 0 || len(c.PrivateKey) > 65536 || len(c.Passphrase) > 4096 {
			return nil, nil, nil, ErrCredential
		}
		key := []byte(c.PrivateKey)
		defer clear(key)
		var signer ssh.Signer
		var err error
		if c.Passphrase != "" {
			pass := []byte(c.Passphrase)
			defer clear(pass)
			signer, err = ssh.ParsePrivateKeyWithPassphrase(key, pass)
		} else {
			signer, err = ssh.ParsePrivateKey(key)
		}
		if err != nil {
			return nil, nil, nil, ErrCredential
		}
		if !strongKey(signer.PublicKey()) {
			return nil, nil, nil, ErrWeakKey
		}
		*public = KeyInfo{Type: signer.PublicKey().Type(), Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
		return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			used = true
			return []ssh.Signer{signer}, nil
		}), wasUsed, func() { signer = nil }, nil
	default:
		return nil, nil, nil, ErrCredential
	}
}

func sshConfig(user string, check ssh.HostKeyCallback) *ssh.ClientConfig {
	alg := ssh.SupportedAlgorithms()
	return &ssh.ClientConfig{
		User: user, HostKeyCallback: check, HostKeyAlgorithms: alg.HostKeys,
		Config: ssh.Config{KeyExchanges: alg.KeyExchanges, Ciphers: alg.Ciphers, MACs: alg.MACs},
	}
}

// Probe deliberately aborts key exchange before authentication. The
// fingerprint must be checked out-of-band before Dial is used.
func (d Dialer) Probe(ctx context.Context, ep Endpoint) (KeyInfo, error) {
	var info KeyInfo
	config := sshConfig(ep.User, func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !strongKey(key) {
			return ErrWeakKey
		}
		info = KeyInfo{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
		return errProbed
	})
	conn, err := d.connect(ctx, ep, config)
	if conn != nil {
		conn.Close()
	}
	if errors.Is(err, errProbed) {
		return info, nil
	}
	if err == nil {
		err = ErrConnect
	}
	return KeyInfo{}, err
}

func (d Dialer) Dial(ctx context.Context, ep Endpoint, pin string, c Credential) (*Connection, error) {
	if !fingerprintPattern.MatchString(pin) {
		return nil, ErrKey
	}
	var public KeyInfo
	auth, used, clearAuth, err := c.auth(&public)
	if err != nil {
		return nil, err
	}
	defer clearAuth()
	config := sshConfig(ep.User, func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !strongKey(key) {
			return ErrWeakKey
		}
		if ssh.FingerprintSHA256(key) != pin {
			return ErrKey
		}
		return nil
	})
	config.Auth = []ssh.AuthMethod{auth}
	conn, err := d.connect(ctx, ep, config)
	if err != nil {
		return nil, err
	}
	if !used() {
		conn.Close()
		return nil, ErrAuth
	}
	if c.Mode == "key" {
		conn.LoginKey = &public
	}
	return conn, nil
}

func (d Dialer) connect(ctx context.Context, ep Endpoint, config *ssh.ClientConfig) (*Connection, error) {
	ep, err := ep.Normalize()
	if err != nil {
		return nil, err
	}
	timeout := d.Timeout
	if timeout == 0 {
		timeout = HandshakeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := d.Policy.resolve(ctx, ep.Address)
	if err != nil {
		return nil, err
	}
	var socket net.Conn
	dialer := net.Dialer{KeepAlive: 20 * time.Second}
	for i, ip := range ips {
		// Connect only to a literal address already checked by the policy.
		endpoint := netip.AddrPortFrom(ip, uint16(ep.Port))
		deadline, _ := ctx.Deadline()
		budget := time.Until(deadline) / time.Duration(len(ips)-i)
		attempt, stop := context.WithTimeout(ctx, budget)
		socket, err = dialer.DialContext(attempt, "tcp", endpoint.String())
		stop()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, ErrTimeout
		}
	}
	if err != nil {
		return nil, ErrConnect
	}
	deadline, _ := ctx.Deadline()
	if err := socket.SetDeadline(deadline); err != nil {
		socket.Close()
		return nil, ErrConnect
	}
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	raw, chans, reqs, err := ssh.NewClientConn(socket, ep.Network(), config)
	stopped := stop()
	if err != nil {
		socket.Close()
		switch {
		case errors.Is(err, errProbed), errors.Is(err, ErrWeakKey), errors.Is(err, ErrKey):
			return nil, err
		case ctx.Err() != nil || !stopped || !time.Now().Before(deadline):
			return nil, ErrTimeout
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, ErrAuth
		default:
			return nil, ErrConnect
		}
	}
	if !stopped || ctx.Err() != nil || socket.SetDeadline(time.Time{}) != nil {
		raw.Close()
		return nil, ErrTimeout
	}
	return &Connection{Client: ssh.NewClient(raw, chans, reqs), Socket: socket}, nil
}
