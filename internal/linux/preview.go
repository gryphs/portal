package linux

import "strings"

// WireCommand is a disclosure of the exact fixed program and its separate
// stdin. Neither is accepted from a client. No SSH credentials, node output
// or file contents are included.
type WireCommand struct {
	Access Access `json:"access"`
	Script string `json:"script"`
	Input  string `json:"input,omitempty"`
}

type CommandPreview struct {
	Commands  []string      `json:"commands"`
	Steps     []WireCommand `json:"steps,omitempty"`
	Grant     Change        `json:"-"`
	Zone      string        `json:"-"`
	Runtime   bool          `json:"-"`
	Permanent bool          `json:"-"`
}

// MatchesPreview requires service reviews to carry an additional state
// snapshot. Every other operation must preserve its entire private binding.
func (c Change) MatchesPreview(requested Change) bool {
	if strings.HasPrefix(requested.Action, "service.") && requested.Access() == Write {
		return requested.binding == "" && c.binding != "" && c.Action == requested.Action && c.Resource == requested.Resource
	}
	return c == requested
}

func (a UnitAction) Preview(r Runner) (CommandPreview, UnitDetails, error) {
	cmd, unit, err := a.plan(r)
	if err != nil {
		return CommandPreview{}, UnitDetails{}, err
	}
	grant := a.Change()
	grant.binding = unit.version
	p, err := cmd.preview(grant, 0)
	return p, unit, err
}

func (a JailChange) Preview(r Runner, clientIP string) (CommandPreview, error) {
	cmd, err := a.plan(r, clientIP)
	if err != nil {
		return CommandPreview{}, err
	}
	return cmd.preview(a.Change(clientIP), 0)
}

func (a FirewallChange) Preview(r Runner, sshPort int) (CommandPreview, error) {
	if err := a.Validate(sshPort); err != nil {
		return CommandPreview{}, err
	}
	cmd, err := a.plan(r, sshPort)
	if err != nil {
		return CommandPreview{}, err
	}
	return cmd.preview(a.Change(), sshPort)
}

// Display the resolved invocations as well as the actual SSH payload. Only
// catalogue-approved tokens with restricted alphabets appear in this summary.
// The summary is never evaluated by a shell.
func (c Command) preview(grant Change, sshPort int) (CommandPreview, error) {
	p, err := c.Prepare(sshPort)
	if err != nil {
		return CommandPreview{}, err
	}
	if p.Access != Write || grant.Action != p.Change.Action || grant.Resource != p.Change.Resource {
		return CommandPreview{}, ErrProtected
	}
	check, err := p.Prerequisite.Prepare(sshPort)
	if err != nil || check.Access != Read {
		return CommandPreview{}, ErrProtected
	}
	read := WireCommand{Read, check.Script, check.Input}
	preview := CommandPreview{Grant: grant, Steps: []WireCommand{read, {Write, p.Script, p.Input}}}
	add := func(argv ...string) { preview.Commands = append(preview.Commands, strings.Join(argv, " ")) }
	a := c.args
	switch c.op {
	case serviceChange:
		add("systemctl", "--no-ask-password", "--no-pager", a[0], "--", a[1])
	case jailChange:
		if a[2] != "" {
			add("fail2ban-client", "get", "sshd", a[0])
		}
		add("fail2ban-client", "set", "sshd", a[0], a[1])
	case changeUFW:
		args := []string{a[1], a[2] + "/" + a[3]}
		if a[4] != "any" {
			args = []string{a[1], "from", a[4], "to", "any", "port", a[2], "proto", a[3]}
		}
		if a[0] == "remove" {
			args = append([]string{"delete"}, args...)
		}
		add(append([]string{"ufw", "--dry-run"}, args...)...)
		add(append([]string{"ufw"}, args...)...)
		preview.Steps = append(preview.Steps, read)
	case changeFirewalld:
		preview.Zone, preview.Runtime, preview.Permanent = a[0], a[3] == "yes", a[4] == "yes"
		zone, action := "--zone="+a[0], "--"+a[2]+"-port="+a[1]
		if preview.Runtime {
			add("firewall-cmd", zone, action)
		}
		if preview.Permanent {
			add("firewall-cmd", "--permanent", zone, action)
		}
		preview.Steps = append(preview.Steps, read)
	default:
		return CommandPreview{}, ErrProtected
	}
	return preview, nil
}
