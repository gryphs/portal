package linux

import (
	"slices"
	"strconv"
	"strings"
)

// Never fetch Environment, ExecStart, command lines or free-form status
// messages. Only these systemd properties are needed for the inspector.
const serviceDetails = `# portal:service-details
systemctl --no-ask-password --no-pager --all show \
  -p Id -p Names -p LoadState -p ActiveState -p SubState -p UnitFileState -p FragmentPath \
  -p Type -p User -p DynamicUser -p MainPID -p Restart -p NRestarts -p CanReload \
  -p Result -p ExecMainCode -p ExecMainStatus -p ActiveEnterTimestamp -p StateChangeTimestamp \
  -p TasksCurrent -p MemoryCurrent -p MemoryPeak -p CPUUsageNSec \
  -p Requires -p Wants -p PartOf -p RequiredBy -p WantedBy -p TriggeredBy -- "$1" || {
    code=$?
    [ "$code" = 4 ] && exit 66
    exit "$code"
}
`

type UnitDetails struct {
	Name        string   `json:"name"`
	Aliases     []string `json:"aliases"`
	Protected   bool     `json:"protected"`
	Locked      bool     `json:"locked"`
	Load        string   `json:"load"`
	Active      string   `json:"active"`
	Sub         string   `json:"sub"`
	Enabled     string   `json:"enabled"`
	Fragment    string   `json:"fragment"`
	Type        string   `json:"type"`
	User        string   `json:"user"`
	Dynamic     bool     `json:"dynamic"`
	MainPID     uint64   `json:"mainPid"`
	Restart     string   `json:"restart"`
	Restarts    *uint64  `json:"restarts,omitempty"`
	CanReload   bool     `json:"canReload"`
	Result      string   `json:"result"`
	ExitCode    string   `json:"exitCode"`
	ExitStatus  string   `json:"exitStatus"`
	Started     string   `json:"started"`
	Changed     string   `json:"changed"`
	Tasks       *uint64  `json:"tasks,omitempty"`
	Memory      *uint64  `json:"memory,omitempty"`
	MemoryPeak  *uint64  `json:"memoryPeak,omitempty"`
	CPUSeconds  *float64 `json:"cpuSeconds,omitempty"`
	Requires    []string `json:"requires"`
	Wants       []string `json:"wants"`
	PartOf      []string `json:"partOf"`
	RequiredBy  []string `json:"requiredBy"`
	WantedBy    []string `json:"wantedBy"`
	TriggeredBy []string `json:"triggeredBy"`
	Truncated   bool     `json:"truncated"`
}

func serviceName(name string) bool {
	return validUnit.MatchString(name) && !strings.HasSuffix(name, "@.service")
}

// Distinguish an unavailable cgroup counter from a measured zero.
func counter(raw string) *uint64 {
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || v == ^uint64(0) {
		return nil
	}
	return &v
}

func InspectService(r Runner, name string) (UnitDetails, error) {
	if !serviceName(name) {
		return UnitDetails{}, ErrInput
	}
	data, err := r.Run(command(serviceInfo, name))
	if err != nil {
		return UnitDetails{}, moduleError(err)
	}
	return parseService(data, name)
}

func parseService(data []byte, name string) (UnitDetails, error) {
	fields := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return UnitDetails{}, ErrFormat
		}
		if _, duplicate := fields[key]; duplicate {
			return UnitDetails{}, ErrFormat
		}
		fields[key] = value
	}
	if fields["LoadState"] == "not-found" {
		return UnitDetails{}, ErrMissing
	}
	id := fields["Id"]
	names := strings.Fields(fields["Names"])
	if !serviceName(id) || !slices.Contains(names, id) || fields["LoadState"] == "" || fields["ActiveState"] == "" {
		return UnitDetails{}, ErrFormat
	}
	if !slices.Contains(names, name) {
		return UnitDetails{}, ErrChanged
	}
	d := UnitDetails{
		Name: id, Aliases: []string{}, Load: fields["LoadState"], Active: fields["ActiveState"], Sub: fields["SubState"],
		Enabled: fields["UnitFileState"], Type: fields["Type"], User: fields["User"], Dynamic: fields["DynamicUser"] == "yes",
		MainPID: number(fields["MainPID"]), Restart: fields["Restart"], Restarts: counter(fields["NRestarts"]),
		CanReload: fields["CanReload"] == "yes", Result: fields["Result"], ExitCode: fields["ExecMainCode"],
		ExitStatus: fields["ExecMainStatus"], Started: fields["ActiveEnterTimestamp"], Changed: fields["StateChangeTimestamp"],
		Tasks: counter(fields["TasksCurrent"]), Memory: counter(fields["MemoryCurrent"]), MemoryPeak: counter(fields["MemoryPeak"]),
	}
	if path := fields["FragmentPath"]; ValidPath(path) && path != "/" {
		d.Fragment = path
	}
	if cpu := counter(fields["CPUUsageNSec"]); cpu != nil {
		seconds := float64(*cpu) / 1e9
		d.CPUSeconds = &seconds
	}
	for _, alias := range names {
		if lockedUnit(alias) {
			d.Locked = true
		}
		if ProtectedUnit(alias) {
			d.Protected = true
		}
		if alias != id {
			if len(d.Aliases) < 64 {
				d.Aliases = append(d.Aliases, alias)
			} else {
				d.Truncated = true
			}
		}
	}
	slices.Sort(d.Aliases)
	group := func(key string) []string {
		entries := strings.Fields(fields[key])
		if len(entries) > 64 {
			d.Truncated = true
			entries = entries[:64]
		}
		slices.Sort(entries)
		return entries
	}
	d.Requires = group("Requires")
	d.Wants = group("Wants")
	d.PartOf = group("PartOf")
	d.RequiredBy = group("RequiredBy")
	d.WantedBy = group("WantedBy")
	d.TriggeredBy = group("TriggeredBy")
	return d, nil
}
