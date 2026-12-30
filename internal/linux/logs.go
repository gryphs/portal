package linux

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type LogQuery struct {
	Source   string
	Unit     string
	Limit    int
	Priority int
	Window   string
}

type LogLine struct {
	At       *time.Time `json:"at,omitempty"`
	Priority int        `json:"priority"`
	Source   string     `json:"source"`
	PID      string     `json:"pid"`
	Message  string     `json:"message"`
}

const journalScript = `# portal:journal
command -v journalctl >/dev/null 2>&1 || exit 127
[ -d /run/log/journal ] || [ -d /var/log/journal ] || exit 127
if [ "$4" = kernel ]; then
  set -- -n "$1" -p "$2" --since "$3" -k
elif [ -n "$5" ]; then
  set -- -n "$1" -p "$2" --since "$3" -u "$5"
else
  set -- -n "$1" -p "$2" --since "$3"
fi
journalctl -q --no-pager --output=json --output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_PID "$@" || exit 77
`

const fileLogScript = `# portal:system-log
case "$1" in
  system) set -- "$2" /var/log/syslog /var/log/messages ;;
  auth) set -- "$2" /var/log/auth.log /var/log/secure ;;
  *) exit 127 ;;
esac
limit=$1
shift
physical=$(cd -P /var/log && pwd -P) || exit 77
[ "$physical" = /var/log ] || exit 78
for file do
  [ ! -L "$file" ] || exit 78
  [ -f "$file" ] || continue
  [ -r "$file" ] || exit 77
  exec tail -n "$limit" -- "$file"
done
exit 66
`

func logWindow(raw string) (string, bool) {
	since, ok := map[string]string{"15m": "15 minutes ago", "1h": "1 hour ago", "6h": "6 hours ago", "24h": "24 hours ago", "7d": "7 days ago"}[raw]
	return since, ok
}

func Logs(r Runner, q LogQuery) ([]LogLine, error) {
	if q.Limit < 1 || q.Limit > 1000 || q.Priority < 0 || q.Priority > 7 {
		return nil, ErrInput
	}
	if q.Unit != "" && (!validUnit.MatchString(q.Unit) || q.Source != "journal") {
		return nil, ErrInput
	}
	limit := strconv.Itoa(q.Limit)
	out := make([]LogLine, 0)
	if q.Source == "system" || q.Source == "auth" {
		data, err := r.Run(command(systemLog, q.Source, limit))
		if err != nil {
			return nil, moduleError(err)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if line != "" {
				out = append(out, LogLine{Message: line, Priority: -1, Source: q.Source})
				if len(out) == q.Limit {
					break
				}
			}
		}
		return out, nil
	}
	if q.Source != "journal" && q.Source != "kernel" {
		return nil, ErrInput
	}
	if _, ok := logWindow(q.Window); !ok {
		return nil, ErrInput
	}
	data, err := r.Run(command(journal, limit, strconv.Itoa(q.Priority), q.Window, q.Source, q.Unit))
	if err != nil {
		return nil, moduleError(err)
	}
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var obj struct {
			Message  json.RawMessage `json:"MESSAGE"`
			Priority json.RawMessage `json:"PRIORITY"`
			Source   json.RawMessage `json:"SYSLOG_IDENTIFIER"`
			Unit     json.RawMessage `json:"_SYSTEMD_UNIT"`
			PID      json.RawMessage `json:"_PID"`
			Stamp    json.RawMessage `json:"__REALTIME_TIMESTAMP"`
		}
		if err := json.Unmarshal(line, &obj); err != nil {
			return nil, ErrFormat
		}
		p := int(number(logValue(obj.Priority)))
		stamp := number(logValue(obj.Stamp))
		item := LogLine{Source: logValue(obj.Source), Priority: p, PID: logValue(obj.PID), Message: logValue(obj.Message)}
		if stamp > 0 && stamp < 1<<57 {
			t := time.UnixMicro(int64(stamp)).UTC()
			item.At = &t
		}
		if item.Source == "" {
			item.Source = logValue(obj.Unit)
		}
		if item.Message == "" {
			item.Message = "（空消息或超长字段）"
		}
		out = append(out, item)
		if len(out) == q.Limit {
			break
		}
	}
	return out, nil
}

func logValue(data json.RawMessage) string {
	if len(data) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(data, &s) == nil {
		return s
	}
	var b []byte
	if json.Unmarshal(data, &b) == nil {
		return strings.ToValidUTF8(string(b), "�")
	}
	return ""
}
