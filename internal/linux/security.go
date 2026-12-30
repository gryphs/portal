package linux

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type SSHPolicy struct {
	PermitRootLogin              string `json:"permitRootLogin"`
	PasswordAuthentication       string `json:"passwordAuthentication"`
	PubkeyAuthentication         string `json:"pubkeyAuthentication"`
	PermitEmptyPasswords         string `json:"permitEmptyPasswords"`
	MaxAuthTries                 int    `json:"maxAuthTries"`
	X11Forwarding                string `json:"x11Forwarding"`
	KbdInteractiveAuthentication string `json:"kbdInteractiveAuthentication"`
}

type Jail struct {
	Active      bool     `json:"active"`
	Banned      []string `json:"banned"`
	TotalFailed uint64   `json:"totalFailed"`
	TotalBanned uint64   `json:"totalBanned"`
	BanTime     int64    `json:"banTime"`
	MaxRetry    int      `json:"maxRetry"`
	HasBanTime  bool     `json:"hasBanTime"`
	HasMaxRetry bool     `json:"hasMaxRetry"`
	HasBanList  bool     `json:"hasBanList"`
}

type Listener struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
}

type SecurityReport struct {
	SSH       SSHPolicy  `json:"ssh"`
	Fail2Ban  Jail       `json:"fail2ban"`
	Peer      string     `json:"peer"`
	Listeners []Listener `json:"listeners"`
	Who       []string   `json:"who"`
	MAC       string     `json:"mac"`
	HasSS     bool       `json:"hasSS"`
}

const securityScript = `# portal:security
sep() { printf '\000'; }
printf '%s' "${SSH_CONNECTION%% *}"
sep
if command -v sshd >/dev/null 2>&1 && config=$(sshd -T 2>/dev/null); then
  printf '%s\n' "$config" | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|maxauthtries|x11forwarding|kbdinteractiveauthentication) '
  unset config
fi
sep
if command -v fail2ban-client >/dev/null 2>&1 && jail=$(fail2ban-client status sshd 2>/dev/null); then
  printf '%s\n' "$jail"
  for key in bantime maxretry; do
    if value=$(fail2ban-client get sshd "$key" 2>/dev/null); then
      printf '%s: %s\n' "$key" "$value"
    fi
  done
fi
sep
if command -v ss >/dev/null 2>&1; then ss -H -lntu && printf 'ss\n'; fi
sep
who 2>/dev/null | head -n 50
sep
if command -v getenforce >/dev/null 2>&1; then
  printf 'SELinux '; getenforce
elif [ -r /sys/module/apparmor/parameters/enabled ]; then
  printf 'AppArmor '; cat /sys/module/apparmor/parameters/enabled
fi
exit 0`

func Security(r Runner) (SecurityReport, error) {
	data, err := r.Run(command(security))
	if err != nil {
		return SecurityReport{}, moduleError(err)
	}
	return parseSecurity(data)
}

func parseSecurity(data []byte) (SecurityReport, error) {
	fields := strings.SplitN(string(data), "\x00", 7)
	if len(fields) != 6 {
		return SecurityReport{}, ErrFormat
	}
	s := SecurityReport{Peer: strings.TrimSpace(fields[0]), Fail2Ban: Jail{Banned: []string{}}, Listeners: []Listener{}, Who: []string{}, MAC: strings.TrimSpace(fields[5])}
	for line := range strings.SplitSeq(fields[1], "\n") {
		if len(line) > 4096 {
			return SecurityReport{}, ErrFormat
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "permitrootlogin":
			s.SSH.PermitRootLogin = f[1]
		case "passwordauthentication":
			s.SSH.PasswordAuthentication = f[1]
		case "pubkeyauthentication":
			s.SSH.PubkeyAuthentication = f[1]
		case "permitemptypasswords":
			s.SSH.PermitEmptyPasswords = f[1]
		case "maxauthtries":
			s.SSH.MaxAuthTries = int(number(f[1]))
		case "x11forwarding":
			s.SSH.X11Forwarding = f[1]
		case "kbdinteractiveauthentication":
			s.SSH.KbdInteractiveAuthentication = f[1]
		}
	}
	j := &s.Fail2Ban
	var headers, banTimes, retries, lists, counts int
	var current string
	seen := map[netip.Addr]bool{}
	for line := range strings.SplitSeq(fields[2], "\n") {
		if strings.TrimSpace(line) == "Status for the jail: sshd" {
			headers++
		}
		label, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch {
		case strings.HasSuffix(label, "Total failed"):
			j.TotalFailed = number(v)
		case strings.HasSuffix(label, "Total banned"):
			j.TotalBanned = number(v)
		case strings.HasSuffix(label, "Currently banned"):
			counts++
			current = strings.TrimSpace(v)
		case strings.HasSuffix(label, "Banned IP list"):
			lists++
			j.HasBanList = true
			for ip := range strings.FieldsSeq(v) {
				if addr, err := netip.ParseAddr(ip); err == nil && addr.Zone() == "" && !seen[addr.Unmap()] {
					addr = addr.Unmap()
					seen[addr] = true
					j.Banned = append(j.Banned, addr.String())
				} else {
					j.HasBanList = false
				}
			}
		case label == "bantime":
			banTimes++
			if v = strings.TrimSpace(v); decimal(v, -1, 1<<53-1) {
				j.BanTime, _ = strconv.ParseInt(v, 10, 64)
				j.HasBanTime = true
			}
		case label == "maxretry":
			retries++
			if v = strings.TrimSpace(v); decimal(v, 1, 1<<31-1) {
				j.MaxRetry, _ = strconv.Atoi(v)
				j.HasMaxRetry = true
			}
		}
	}
	j.Active = headers == 1
	j.HasBanTime = j.HasBanTime && banTimes == 1
	j.HasMaxRetry = j.HasMaxRetry && retries == 1
	j.HasBanList = j.HasBanList && lists == 1 && (counts == 0 || counts == 1 && current == strconv.Itoa(len(j.Banned)))
	if !j.HasBanList {
		j.Banned = []string{}
	}
	// Only the marker appended after a successful ss command is authoritative.
	listeners := fields[3]
	s.HasSS = listeners == "ss\n" || strings.HasSuffix(listeners, "\nss\n")
	listeners = strings.TrimSuffix(listeners, "ss\n")
	for line := range strings.SplitSeq(listeners, "\n") {
		if !s.HasSS {
			break
		}
		if len(line) > 4096 {
			return SecurityReport{}, ErrFormat
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 || (f[0] != "tcp" && f[0] != "udp") {
			s.HasSS = false
			s.Listeners = []Listener{}
			break
		}
		s.Listeners = append(s.Listeners, Listener{Protocol: f[0], Address: f[4]})
	}
	for line := range strings.SplitSeq(fields[4], "\n") {
		if line != "" {
			s.Who = append(s.Who, line)
			if len(s.Who) == 50 {
				break
			}
		}
	}
	return s, nil
}

type JailChange struct {
	Action   string `json:"action"`
	Value    string `json:"value"`
	Expected string `json:"expected,omitempty"`
}

func (a JailChange) Validate() error {
	switch a.Action {
	case "bantime":
		if a.Expected != a.Value && decimal(a.Expected, -1, 1<<53-1) && slices.Contains([]string{"600", "1800", "3600", "21600", "86400"}, a.Value) {
			return nil
		}
	case "maxretry":
		if a.Expected != a.Value && decimal(a.Expected, 1, 1<<31-1) && slices.Contains([]string{"3", "5", "8", "10"}, a.Value) {
			return nil
		}
	case "unbanip", "banip":
		ip, err := netip.ParseAddr(a.Value)
		if a.Expected == "" && err == nil && ip.Zone() == "" && ip.IsGlobalUnicast() && ip.Unmap().String() == a.Value {
			return nil
		}
	}
	return ErrInput
}

func (a JailChange) Change(clientIP string) Change {
	binding := a.Expected
	if a.Action == "banip" {
		binding = clientIP
	}
	return Change{Action: "jail." + a.Action, Resource: a.Value, binding: binding}
}

const jailWrite = `# portal:fail2ban-change
case "$1" in
  bantime|maxretry)
    current=$(fail2ban-client get sshd "$1") || exit 73
    [ "$current" = "$3" ] || exit 73
    ;;
esac
fail2ban-client set sshd "$1" "$2"`

func (a JailChange) plan(r Runner, clientIP string) (Command, error) {
	if err := a.Validate(); err != nil {
		return Command{}, err
	}
	state, err := Security(r)
	if err != nil {
		return Command{}, err
	}
	if err := a.check(state, clientIP); err != nil {
		return Command{}, err
	}
	return command(jailChange, a.Action, a.Value, a.Expected), nil
}

func ChangeJail(r Runner, a JailChange, clientIP string) error {
	cmd, err := a.plan(r, clientIP)
	if err != nil {
		return err
	}
	_, err = r.Run(cmd)
	return moduleError(err)
}

func (a JailChange) check(state SecurityReport, clientIP string) error {
	j := state.Fail2Ban
	if !j.Active {
		return ErrUnsupported
	}
	switch a.Action {
	case "bantime":
		if !j.HasBanTime || strconv.FormatInt(j.BanTime, 10) != a.Expected {
			return ErrChanged
		}
	case "maxretry":
		if !j.HasMaxRetry || strconv.Itoa(j.MaxRetry) != a.Expected {
			return ErrChanged
		}
	case "banip":
		for _, raw := range []string{state.Peer, clientIP} {
			ip, err := netip.ParseAddr(raw)
			if err != nil || ip.Zone() != "" {
				return ErrProtected
			}
			ip = ip.Unmap()
			if (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || ip.String() == a.Value {
				return ErrProtected
			}
		}
		if !j.HasBanList {
			return ErrChanged
		}
		if slices.Contains(j.Banned, a.Value) {
			return ErrExists
		}
	case "unbanip":
		if !j.HasBanList || !slices.Contains(j.Banned, a.Value) {
			return ErrChanged
		}
	}
	return nil
}
