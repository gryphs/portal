// Package remote is the only outbound SSH transport used by Portal.
package remote

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	ErrSFTP       = errors.New("SFTP subsystem unavailable")
	ErrRevision   = errors.New("SSH target revision changed")
	ErrTarget     = errors.New("invalid SSH endpoint")
	ErrForbidden  = errors.New("SSH destination is outside the permitted networks")
	ErrCredential = errors.New("invalid SSH credential")
	ErrKey        = errors.New("SSH host key does not match the recorded fingerprint")
	ErrWeakKey    = errors.New("SSH key type or strength is not supported")
	ErrConnect    = errors.New("cannot establish SSH connection")
	ErrAuth       = errors.New("SSH authentication failed")
	ErrTimeout    = errors.New("SSH operation timed out")
	ErrLimit      = errors.New("remote response exceeds configured limit")
	ErrBusy       = errors.New("too many active connections")
)

type Endpoint struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user"`
}

var validUser = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,62}[$]?$`)
var validLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func (e Endpoint) Normalize() (Endpoint, error) {
	e.Address = strings.ToLower(strings.TrimSpace(e.Address))
	e.User = strings.TrimSpace(e.User)
	if e.Port < 1 || e.Port > 65535 || !validUser.MatchString(e.User) || len(e.Address) > 253 {
		return Endpoint{}, ErrTarget
	}
	if ip, err := netip.ParseAddr(e.Address); err == nil {
		if ip.Zone() != "" {
			return Endpoint{}, ErrTarget
		}
		e.Address = ip.Unmap().String()
	} else {
		// Avoid resolver-specific interpretations of malformed numeric IPv4.
		if strings.Trim(e.Address, "0123456789.") == "" {
			return Endpoint{}, ErrTarget
		}
		for _, s := range strings.Split(e.Address, ".") {
			if !validLabel.MatchString(s) {
				return Endpoint{}, ErrTarget
			}
		}
	}
	return e, nil
}

func (e Endpoint) Network() string { return net.JoinHostPort(e.Address, strconv.Itoa(e.Port)) }

// Policy is set by the platform host administrator, never by HTTP callers.
// Without an allowlist, unicast LAN and public addresses are reachable.
// Loopback requires an explicit loopback prefix (e.g. 127.0.0.1/32).
type Policy struct {
	Networks []netip.Prefix
}

func ParsePolicy(cidrs string) (Policy, error) {
	var p Policy
	if cidrs == "" {
		return p, nil
	}
	if len(cidrs) > 4096 || strings.ContainsAny(cidrs, "\r\n\x00") || strings.Count(cidrs, ",") >= 64 {
		return Policy{}, ErrTarget
	}
	for _, s := range strings.Split(cidrs, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
			return Policy{}, ErrTarget
		}
		p.Networks = append(p.Networks, prefix)
	}
	return p, nil
}

func (p Policy) permits(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
		return false
	}
	if len(p.Networks) == 0 {
		return !ip.IsLoopback()
	}
	for _, prefix := range p.Networks {
		if prefix.Contains(ip) && (!ip.IsLoopback() || prefix.Addr().IsLoopback()) {
			return true
		}
	}
	return false
}

func (p Policy) resolve(ctx context.Context, address string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrConnect
	}
	allowed := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if p.permits(ip) {
			allowed = append(allowed, ip.Unmap())
		}
	}
	if len(allowed) == 0 {
		return nil, ErrForbidden
	}
	return allowed, nil
}
