// Package transport owns the single HTTPS and WSS listener. Certificate
// private keys live inside the encrypted database, never in the frontend.
package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"portal/internal/store"
)

const Port = "11888"

var ErrSAN = errors.New("invalid certificate IP or DNS name")

type certificateRecord struct {
	Cert  []byte
	Key   []byte
	Extra []string
}

type Certificate struct {
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
	Names       []string  `json:"names"`
	Public      []byte    `json:"-"`
	pair        tls.Certificate
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ParseNames(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	values := strings.Split(raw, ",")
	if len(values) > 64 {
		return nil, ErrSAN
	}
	out := make([]string, 0, len(values))
	for _, item := range values {
		v := strings.ToLower(strings.TrimSpace(item))
		if ip, err := netip.ParseAddr(v); err == nil {
			if ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
				return nil, ErrSAN
			}
			v = ip.Unmap().String()
		} else {
			if len(v) > 253 || strings.Trim(v, "0123456789.") == "" {
				return nil, ErrSAN
			}
			for _, label := range strings.Split(v, ".") {
				if !dnsLabel.MatchString(label) {
					return nil, ErrSAN
				}
			}
		}
		out = append(out, v)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func localNames(extra []string) []string {
	names := append([]string{"localhost", "127.0.0.1", "::1"}, extra...)
	if host, err := os.Hostname(); err == nil {
		if v, err := ParseNames(host); err == nil {
			names = append(names, v...)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if netIP, ok := a.(*net.IPNet); ok && netIP.IP.IsGlobalUnicast() {
				names = append(names, netIP.IP.String())
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func issue(now time.Time, extra []string) (certificateRecord, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return certificateRecord{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return certificateRecord{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Portal", Organization: []string{"Portal"}},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, s := range localNames(extra) {
		if ip := net.ParseIP(s); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, s)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return certificateRecord{}, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return certificateRecord{}, err
	}
	return certificateRecord{Cert: der, Key: key, Extra: extra}, nil
}

func Describe(der []byte) (Certificate, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Certificate{}, err
	}
	sum := sha256.Sum256(der)
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return Certificate{
		Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		Expires:     leaf.NotAfter, Names: names,
		Public: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pair:   tls.Certificate{Leaf: leaf, Certificate: [][]byte{der}},
	}, nil
}

func load(rec certificateRecord) (Certificate, error) {
	c, err := Describe(rec.Cert)
	if err != nil {
		return Certificate{}, err
	}
	key, err := x509.ParsePKCS8PrivateKey(rec.Key)
	if err != nil {
		return Certificate{}, err
	}
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok || !priv.PublicKey.Equal(c.pair.Leaf.PublicKey) {
		return Certificate{}, errors.New("mismatched TLS key")
	}
	c.pair.PrivateKey = priv
	return c, nil
}

// Ensure keeps the same certificate across restarts. Additional names are
// persisted and remain valid on automatic renewal. An explicit rotation can
// also replace the requested extra names.
func Ensure(db *store.DB, extra []string, rotate bool) (Certificate, error) {
	var out Certificate
	requested, err := ParseNames(strings.Join(extra, ","))
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	err = db.Update(func(tx *store.Tx) error {
		rec, err := store.Get[certificateRecord](tx, store.Settings, "tls")
		if err == nil {
			defer clear(rec.Key)
			out, err = load(rec)
			if err != nil {
				return err
			}
			if !rotate {
				requested, err = ParseNames(strings.Join(append(slices.Clone(rec.Extra), requested...), ","))
				if err != nil {
					return err
				}
				if out.Expires.After(now.Add(14*24*time.Hour)) && slices.Equal(rec.Extra, requested) {
					return nil
				}
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		rec, err = issue(now, requested)
		if err != nil {
			return err
		}
		defer clear(rec.Key)
		out, err = load(rec)
		if err != nil {
			return err
		}
		if err := tx.Put(store.Settings, "tls", rec); err != nil {
			return err
		}
		return tx.Audit(store.Actor{Name: "local"}, "tls.issue", out.Fingerprint, "ok")
	})
	return out, err
}

type Manager struct {
	current atomic.Pointer[Certificate]
}

func NewManager(c Certificate) *Manager {
	m := &Manager{}
	m.Replace(c)
	return m
}
func (m *Manager) Replace(c Certificate) { m.current.Store(&c) }
func (m *Manager) Info() Certificate     { return *m.current.Load() }
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &m.current.Load().pair, nil },
	}
}

// AcceptHost blocks unrecognized DNS aliases. Only SANs served by this
// installation may be used for the HTTP Host and WebSocket Origin.
func (m *Manager) AcceptHost(authority string) bool {
	name, port, err := net.SplitHostPort(authority)
	if err != nil || port != Port || name == "" {
		return false
	}
	if strings.ContainsAny(name, "\r\n\t /@%;,\\") {
		return false
	}
	return m.current.Load().pair.Leaf.VerifyHostname(name) == nil
}

func Address(bind string) (string, error) {
	if bind != "" {
		ip, err := netip.ParseAddr(bind)
		if err != nil || ip.Zone() != "" || ip.IsMulticast() {
			return "", fmt.Errorf("bind: %w", ErrSAN)
		}
		bind = ip.String()
	}
	return net.JoinHostPort(bind, Port), nil
}
