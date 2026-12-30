package linux

import (
	"bytes"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Use the node's clock for the entire rolling window, including classic
// syslog records without a year. Never merge a journal with its file mirror.
func (s *ProbeSample) parseLogins(p probeSection) {
	s.Logins.Status = p.status
	if !s.Logins.Available() {
		return
	}
	head, rows, _ := bytes.Cut(p.data, []byte{'\n'})
	source, rows, ok := bytes.Cut(rows, []byte{'\n'})
	if len(head) > 32 || len(source) > 8 {
		s.Logins.Status = Invalid
		return
	}
	stamp := strings.Fields(string(head))
	if !ok || len(stamp) != 2 || !decimal(stamp[0], 1, 253402300799) ||
		!slices.Contains([]string{"journal", "auth.log", "secure"}, string(source)) {
		s.Logins.Status = Invalid
		return
	}
	zone, err := time.Parse("-0700", stamp[1])
	_, offset := zone.Zone()
	if err != nil || len(stamp[1]) != 5 || stamp[1][3] > '5' || offset < -14*3600 || offset > 14*3600 {
		s.Logins.Status = Invalid
		return
	}
	now := time.Unix(int64(number(stamp[0])), 0).In(time.FixedZone("", offset))
	s.LogUntil = now.UTC()
	s.LogSource = string(source)
	if s.LogSource != "journal" {
		// A large auth.log can contain months of entries. Its tail is
		// sufficient only if the oldest row spans the requested window.
		trimmed := bytes.TrimRight(rows, "\n")
		start := bytes.LastIndexByte(trimmed, '\n') + 1
		if raw, found := bytes.CutPrefix(trimmed[start:], []byte("@first ")); found {
			rows = rows[:start]
			if len(raw) > 40 {
				p.status = Partial
			} else if at, valid := loginTime(string(raw), now, false); !valid || at.After(now.Add(-LoginWindow)) {
				p.status = Partial
			}
		}
	}
	p.data = rows
	s.Logins = readEvidence(p, 1001, false, func(f []string) (Login, string, bool) {
		if len(f) != 5 || f[1] != "Failed" && f[1] != "Accepted" ||
			!slices.Contains([]string{"password", "publickey", "keyboard-interactive/pam", "keyboard-interactive", "hostbased", "none", "gssapi-with-mic", "other"}, f[2]) {
			return Login{}, "", false
		}
		at, valid := loginTime(f[0], now, s.LogSource == "journal")
		addr, err := netip.ParseAddr(f[4])
		if !valid || at.After(now.Add(time.Second)) || err != nil || addr.Zone() != "" {
			return Login{}, "", false
		}
		event := Login{At: at.UTC(), Success: f[1] == "Accepted", IP: addr.Unmap().String(), Method: f[2]}
		if event.Success && f[3] != "-" && localUserName.MatchString(f[3]) {
			event.User = strings.Clone(f[3])
		}
		return event, "", true
	})
	s.Logins.Items = slices.DeleteFunc(s.Logins.Items, func(l Login) bool { return l.At.Before(now.Add(-LoginWindow)) })
	slices.SortStableFunc(s.Logins.Items, func(a, b Login) int { return a.At.Compare(b.At) })
}

func loginTime(stamp string, now time.Time, journal bool) (time.Time, bool) {
	if journal {
		sec, fraction, ok := strings.Cut(stamp, ".")
		if !ok || !decimal(sec, 1, 253402300799) || len(fraction) != 6 || strings.Trim(fraction, "0123456789") != "" {
			return time.Time{}, false
		}
		return time.Unix(int64(number(sec)), int64(number(fraction))*1000), true
	}
	if at, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
		return at, true
	}
	at, err := time.ParseInLocation("2006-Jan-2-15:04:05", strconv.Itoa(now.Year())+"-"+stamp, now.Location())
	if err != nil {
		return time.Time{}, false
	}
	if at.Month() == time.December && now.Month() == time.January {
		at = at.AddDate(-1, 0, 0)
	}
	return at, true
}
