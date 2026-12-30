package linux

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type stub struct {
	data   string
	err    error
	script string
	input  string
}

func (s *stub) Run(cmd Command) ([]byte, error) {
	plan, err := cmd.Prepare(22)
	if err != nil {
		return nil, err
	}
	s.script, s.input = plan.Script, plan.Input
	return []byte(s.data), s.err
}

func TestUnits(t *testing.T) {
	r := &stub{data: "nginx.service loaded active running A web server\nssh.service loaded active running SSH\n\x00nginx.service enabled enabled\nacme.service disabled enabled\n"}
	list, err := Services(r)
	if err != nil || len(list) != 3 || list[0].Active != "inactive" || list[1].Name != "nginx.service" || list[1].Description != "A web server" || list[1].Enabled != "enabled" || !list[2].Protected {
		t.Fatal(list, err)
	}
	for _, tc := range []UnitAction{{"sshd.service", "stop"}, {"systemd-resolved.service", "restart"}, {"--bad.service", "start"}, {"x.service; cat", "start"}, {"x.service", "restart; exit"}, {"a@.service", "enable"}} {
		r.script = ""
		if err := ChangeService(r, tc); err == nil || r.script != "" {
			t.Error("allowed", tc)
		}
	}
	r.data = "Id=app@svc-01.service\nNames=app@svc-01.service\nLoadState=loaded\nActiveState=active\n"
	if err := ChangeService(r, UnitAction{"app@svc-01.service", "restart"}); err != nil || r.input != "restart\napp@svc-01.service\n" || strings.Contains(r.script, "app@svc-01.service") {
		t.Fatal(err)
	}
	r.err = &ExecError{Status: 127}
	if _, err := Services(r); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestJournal(t *testing.T) {
	r := &stub{data: `{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"4","SYSLOG_IDENTIFIER":"app","MESSAGE":"service ready","_PID":"321"}
{"MESSAGE":[65,66,67],"_SYSTEMD_UNIT":"app.service"}`}
	q := LogQuery{Source: "journal", Window: "1h", Priority: 7, Limit: 100, Unit: "app.service"}
	logs, err := Logs(r, q)
	if err != nil || len(logs) != 2 || logs[0].At.Unix() != 1700000000 || logs[0].Priority != 4 || logs[1].Message != "ABC" || logs[1].Source != "app.service" {
		t.Fatal(logs, err)
	}
	q.Unit = "*"
	if _, err := Logs(r, q); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	q.Unit = ""
	q.Source = "auth"
	r.data = "line 1\nline 2\n"
	if files, err := Logs(r, q); err != nil || len(files) != 2 || files[0].Priority != -1 {
		t.Fatal(files, err)
	}
}

func TestLogScriptUsesPhysicalDirectoryAndRegularFiles(t *testing.T) {
	base := t.TempDir()
	logs := filepath.Join(base, "log")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	// Replace every fixed log root before invoking the shell. No system
	// logs or other directories outside the fixture are read.
	script := program(strings.ReplaceAll(fileLogScript, "/var/log", quote(logs)), 2)
	read := func(source, want string, status int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
		cmd.Stdin = strings.NewReader(source + "\n1\n")
		output, err := cmd.Output()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != status || string(output) != want {
			t.Fatalf("read %q: %q, %v", source, output, err)
		}
	}
	read("auth", "", 66)
	if err := os.WriteFile(filepath.Join(logs, "messages"), []byte("first\nlast\n"), 0600); err != nil {
		t.Fatal(err)
	}
	read("system", "last\n", 0)
	if err := os.Symlink("messages", filepath.Join(logs, "auth.log")); err != nil {
		t.Fatal(err)
	}
	read("auth", "", 78)
	if err := os.Rename(logs, logs+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(logs+"\n", logs); err != nil {
		t.Fatal(err)
	}
	read("system", "", 78)
}

func TestDiskScan(t *testing.T) {
	r := localRunner{t.Context()}
	root := filepath.Join(t.TempDir(), "数据 'a' $USER")
	dir := filepath.Join(root, "a b'")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bigFile := filepath.Join(dir, "稀疏 file")
	f, err := os.Create(bigFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.WriteFile(filepath.Join(root, "index"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	usage, err := DiskUsage(r, root)
	if err != nil || usage.Partial || usage.Count != 1 || usage.Items[0].Path != dir || usage.Total != usage.Direct+usage.Items[0].Bytes {
		t.Fatal(usage, err)
	}
	large, err := LargeFiles(r, root, 1)
	if err != nil || large.Partial || large.Count != 1 || large.Items[0].Bytes != 1<<20 || large.Items[0].Path != bigFile {
		t.Fatal(large, err)
	}
	if err := os.Symlink(root, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := DiskUsage(r, filepath.Join(root, "alias", filepath.Base(dir))); !errors.Is(err, ErrProtected) {
		t.Fatal("scanned via redirected parent", err)
	}
	for _, p := range []string{"", "..", "/a/..", "/etc//passwd", "/proc/sys", "/dev", "/a\nb", "/sys", "/node\u202e"} {
		if _, err := DiskUsage(r, p); !errors.Is(err, ErrInput) {
			t.Error(p, err)
		}
	}
}

func TestProcesses(t *testing.T) {
	r := &stub{data: " 98 root 15.1 0.1 2048 150 S+ hello world\n"}
	ps, err := Processes(r)
	if err != nil || len(ps) != 1 || ps[0].Name != "hello world" || ps[0].RSS != 2<<20 {
		t.Fatal(err)
	}
	if strings.Contains(r.script, "args=") {
		t.Fatal("command-line arguments collected")
	}
}

func TestPathsRejectInvisibleControlsAndKeepJoiners(t *testing.T) {
	for _, name := range []string{"\u200b", "\u2060", "\u00ad", "\u2028", "\u2029", "\u202e", "\u2066", "\ufeff", "\ufffd", "\xff"} {
		p := "/dir/a" + name + "b"
		a := FileChange{Action: "mkdir", Path: p}
		if ValidPath(p) || scanAllowed(p) || a.Validate() == nil {
			t.Errorf("accepted ambiguous path %q", p)
		}
	}
	for _, p := range []string{"/目录/  前 后  ", "/目录/👩\u200d💻", "/目录/ب\u200cت"} {
		if !ValidPath(p) || !scanAllowed(p) {
			t.Errorf("rejected %q", p)
		}
	}
}

func TestDiskOnlyUsesRelativePathsUnderCheckedRoot(t *testing.T) {
	data := []byte("9\t/root/absolute\x008\t../peer\x007\t./../peer\x006\t.//ambiguous\x005\t./\x004\t./name  here \x00\x00portal-status=0\x00")
	r, err := parseDisk("/root", data, true)
	if err != nil || !r.Partial || r.Total != 4 || r.Count != 1 || r.Items[0].Path != "/root/name  here " {
		t.Fatalf("unexpected report %+v: %v", r, err)
	}
}
