//go:build e2e

// Package integration exercises a packaged Portal instance against private
// loopback-only SSH protocol fixtures. Received commands are never executed.
package integration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"portal/internal/sshtest"
)

type testNode struct {
	Name       string `json:"name"`
	Port       int    `json:"port"`
	Pin        string `json:"fingerprint"`
	PrivateKey string `json:"privateKey"`
}
type testState struct {
	Origin string     `json:"origin"`
	SPKI   string     `json:"spki"`
	Admin  string     `json:"admin"`
	Login  string     `json:"login"`
	SSH    string     `json:"ssh"`
	Nodes  []testNode `json:"nodes"`
}

func TestBrowser(t *testing.T) {
	path := os.Getenv("PORTAL_E2E_BINARY")
	if path == "" {
		t.Skip("set PORTAL_E2E_BINARY to a Linux Portal executable")
	}
	binary, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	base := "https://127.0.0.1:11888"
	state := testState{Origin: base, Admin: "fixture-owner", Login: rand.Text(), SSH: sshtest.Password}
	for i, name := range []string{"edge-sfo-01", "api-tokyo-02", "db-sg-01", "cache-hk-01", "staging-01", "worker-eu-03"} {
		directory := "file://127.0.0.1/var/%E6%B5%8B%E8%AF%95"
		if i == 1 {
			directory = "file://other.invalid/private"
		}
		server := sshtest.WithPrompt(t, commands(i, name), "\x1b]7;"+directory+"\x07fixture$ ")
		state.Nodes = append(state.Nodes, testNode{name, server.Port, server.Fingerprint, server.PrivateKey})
	}
	init := exec.Command(binary, "init", "--admin", state.Admin, "--password-stdin", "--data-dir", root)
	init.Stdin = strings.NewReader(state.Login + "\n")
	if output, err := init.CombinedOutput(); err != nil {
		t.Fatalf("init: %v %s", err, output)
	}
	pub, err := os.ReadFile(filepath.Join(root, "portal.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pub)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	state.SPKI = base64.StdEncoding.EncodeToString(pin[:])
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}, Timeout: time.Second}
	defer client.CloseIdleConnections()
	server := exec.Command(binary, "serve", "--data-dir", root, "--bind=127.0.0.1", "--ssh-cidr=127.0.0.1/32")
	server.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	server.Stdout = os.Stdout
	server.Stderr = os.Stderr
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		server.Process.Signal(syscall.SIGTERM)
		if err := server.Wait(); err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r, err := client.Get(base)
		if err == nil {
			r.Body.Close()
			if r.StatusCode != 200 {
				t.Fatal("web returned", r.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(80 * time.Millisecond)
	}
	for _, source := range []string{"--data-dir=" + root, "--cert-file=" + filepath.Join(root, "portal.crt")} {
		b, err := exec.CommandContext(t.Context(), binary, "health", "--json", source).CombinedOutput()
		var check struct{ URL, TLS, Fingerprint string }
		if err != nil || json.Unmarshal(b, &check) != nil || check.URL != base || check.TLS != "TLS 1.3" || len(check.Fingerprint) != 64 {
			t.Fatalf("portal health failed: %v %s", err, b)
		}
	}
	stateFile := filepath.Join(root, "browser.json")
	hold := os.Getenv("PORTAL_E2E_HOLD")
	if hold != "" {
		info, err := os.Lstat(hold)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			t.Fatal("private preview directory required")
		}
		stateFile = filepath.Join(hold, "browser.json")
	}
	b, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(stateFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(stateFile)
	if _, err = f.Write(b); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if hold != "" {
		t.Log("Preview ready", stateFile)
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Minute)
		defer cancel()
		for {
			if _, err := os.Stat(filepath.Join(hold, "stop")); err == nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
	cmd := exec.CommandContext(t.Context(), "./node_modules/.bin/playwright", "test")
	cmd.Dir = "../web"
	cmd.Env = append(os.Environ(), "PORTAL_E2E_STATE="+stateFile)
	output, err := cmd.CombinedOutput()
	t.Log(state.redact(string(output)))
	if err != nil {
		t.Fatal(err)
	}
}

// The Playwright reporter may include request headers on network failures.
// Keep transient browser tokens and the fixture keys out of CI logs.
func (s testState) redact(report string) string {
	for _, secret := range []string{s.Login, s.SSH} {
		if secret != "" {
			report = strings.ReplaceAll(report, secret, "[redacted]")
		}
	}
	for _, node := range s.Nodes {
		for line := range strings.Lines(node.PrivateKey) {
			if v := strings.TrimSpace(line); v != "" {
				report = strings.ReplaceAll(report, v, "[redacted]")
			}
		}
	}
	var sanitized strings.Builder
	for line := range strings.Lines(report) {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "cookie:") || strings.Contains(lower, "x-portal-") || strings.Contains(lower, "__host-portal") || strings.Contains(lower, "sec-websocket-protocol") || strings.Contains(lower, "authorization:") {
			sanitized.WriteString("  [redacted request header]\n")
			continue
		}
		sanitized.WriteString(line)
	}
	return sanitized.String()
}

func TestRedactReport(t *testing.T) {
	state := testState{Login: "test-login", SSH: "ssh-pass", Nodes: []testNode{{PrivateKey: "first-line\nprivate-data\n"}}}
	got := state.redact("error test-login\n  - COOKIE: abc\n - x-portal-csrf: def\nprivate-data\nssh-pass\n")
	for _, secret := range []string{"abc", "def", "test-login", "ssh-pass", "private-data"} {
		if strings.Contains(got, secret) {
			t.Fatal("sensitive content remained")
		}
	}
	if !strings.Contains(got, "error") {
		t.Fatal("lost error context")
	}
}

func commands(i int, name string) sshtest.ExecFunc {
	var step, userTime, probes atomic.Int64
	var active, banChanged, unbanned, ruleRemoved, runtimeOnly atomic.Bool
	active.Store(true)
	return func(cmd string, in io.Reader, out, _ io.Writer) uint32 {
		raw, err := io.ReadAll(io.LimitReader(in, 8192))
		if err != nil {
			return 1
		}
		input := string(raw)
		switch {
		case strings.Contains(cmd, "portal:posture"):
			if input != "" {
				return 64
			}
			// Exercise recovery without an initial result and a later
			// interruption when a valid snapshot is already available.
			if i == 4 && probes.Add(1) == 1 {
				return 77
			}
			if i == 5 && probes.Add(1) > 1 {
				io.WriteString(out, "incomplete frame")
				break
			}
			scenario := [...]sshtest.SecurityScenario{sshtest.AccountChange, sshtest.Correlated, sshtest.Restricted, sshtest.Quiet, sshtest.Exposed, sshtest.Quiet}
			io.WriteString(out, sshtest.Posture(time.Now(), scenario[i]))
		case strings.Contains(cmd, "portal:metrics"):
			n := 2 + int(step.Add(1))
			cpu := 14 + (i*19+n*7)%41
			busy := int(userTime.Add(int64(cpu)))
			free := 3700 + (i*535+n*130)%2600
			used := 23 + (i*11)%60
			counters := func(a int) string {
				ticks := busy - (n-a)*cpu
				return fmt.Sprintf("cpu %d 0 0 %d\neth0: %d 0 0 0 0 0 0 0 %d", ticks, a*100-ticks, a*10563211, a*3781901)
			}
			osName := []string{"Ubuntu 24.04 LTS", "Debian GNU/Linux 13", "Rocky Linux 9", "Ubuntu 22.04 LTS", "AlmaLinux 9", "Debian GNU/Linux 13"}[i]
			io.WriteString(out, strings.Join([]string{
				counters(n - 1), "2457123 123456", fmt.Sprintf("MemTotal: 8388608 kB\nMemAvailable: %d kB\nSwapTotal: 2097152 kB\nSwapFree: 2097152 kB", free*1024),
				"0.61 0.53 0.44 2/243 53112", name + "\n6.8.0-48-generic\nx86_64", "PRETTY_NAME=" + osName, "4\nmodel name : Virtual processor",
				fmt.Sprintf("/dev/vda1 104857600 %d %d %d%% /\n/dev/vdb 524288000 97517568 426770432 19%% /data", used*1048576, (100-used)*1048576, used),
				"boot", counters(n),
			}, "\x00"))
		case strings.Contains(cmd, "portal:services"):
			state := "inactive dead"
			if active.Load() {
				state = "active running"
			}
			fmt.Fprintf(out, "nginx.service loaded %s Nginx Web Server\nssh.service loaded active running OpenSSH Server\ncron.service loaded active running Regular background program processing daemon\npostgresql.service loaded active running PostgreSQL Server\ncache-sync.service loaded active running Cache sync\nredis-server.service loaded failed failed Redis service\n\x00nginx.service enabled enabled\nssh.service enabled enabled\ncron.service enabled enabled\ncache-sync.service enabled enabled\nredis-server.service disabled disabled\npostgresql.service enabled enabled\n", state)
		case strings.Contains(cmd, "portal:service-details"):
			unit := "nginx.service"
			pid := 535
			if input == "cache-sync.service\n" {
				unit, pid = "cache-sync.service", 617
			}
			if input == "cron.service\n" {
				unit = "cron.service"
			}
			if input == "ssh.service\n" {
				unit = "ssh.service"
			}
			state := "active"
			if unit == "nginx.service" && !active.Load() {
				state = "inactive"
			}
			fmt.Fprintf(out, `Id=%s
Names=%s
LoadState=loaded
ActiveState=%s
UnitFileState=enabled
SubState=running
Type=forking
MainPID=%d
NRestarts=2
Restart=on-failure
MemoryCurrent=91410432
MemoryPeak=141379584
TasksCurrent=7
CPUUsageNSec=36929143000
User=www-data
FragmentPath=/usr/lib/systemd/system/%s
Result=success
CanReload=yes
ActiveEnterTimestamp=Tue 2026-12-29 12:05:11 UTC
StateChangeTimestamp=Tue 2026-12-29 12:05:11 UTC
Requires=sysinit.target system.slice
Wants=network-online.target
WantedBy=multi-user.target
TriggeredBy=%s.socket
Conflicts=legacy.service
PropagatesReloadTo=worker.service
`, unit, unit, state, pid, unit, strings.TrimSuffix(unit, ".service"))
		case strings.Contains(cmd, "portal:service-change"):
			if strings.HasPrefix(input, "stop\n") {
				active.Store(false)
			} else {
				active.Store(true)
			}
		case strings.Contains(cmd, "portal:process-details"):
			name, pid, parent, service := "nginx", "535", "1", "nginx.service"
			if input == "617\n" {
				name, pid, parent, service = "cache-sync", "617", "1", "cache-sync.service"
			}
			if input == "638\n" {
				name, pid, parent, service = "mysqld", "638", "1", "mysql.service"
			}
			if input == "1\n" {
				name, pid, parent, service = "systemd", "1", "0", ""
			}
			fmt.Fprint(out, strings.Join([]string{
				"102 743 146 0", "Name: " + name + "\nPid: " + pid + "\nPPid: " + parent + "\nState: S (sleeping)\nUid: 0 33 33 33\nGid: 0 33 33 33\nThreads: 8\nVmRSS: 83832 kB\nVmHWM: 90000 kB\nVmSwap: 0 kB\nVmSize: 130200 kB\nvoluntary_ctxt_switches: 703421\nnonvoluntary_ctxt_switches: 813",
				"read_bytes: 85983232\nwrite_bytes: 48640000", service, "48251.20", "100", sshtest.NetworkBoot, "102 743 146 0",
			}, "\x00"))
		case strings.Contains(cmd, "portal:processes"):
			io.WriteString(out, "1 root 0.0 0.2 12136 28412 Ss systemd\n535 www-data 13.5 2.3 83832 1362 S nginx\n636 postgres 6.1 15.6 546712 83156 R postgres\n617 www-data 0.1 0.8 15236 174 S cache-sync\n")
		case strings.Contains(cmd, "portal:system-log"):
			io.WriteString(out, "status: fixture ready\n")
		case strings.Contains(cmd, "portal:journal"):
			for row := range 40 {
				obj := map[string]string{"MESSAGE": "Configuration loaded successfully · 配置已加载", "PRIORITY": strconv.Itoa(3 + row%5), "SYSLOG_IDENTIFIER": "nginx", "_PID": "535", "__REALTIME_TIMESTAMP": strconv.FormatInt(time.Now().Add(time.Duration(row-40)*time.Second).UnixMicro(), 10)}
				json.NewEncoder(out).Encode(obj)
			}
		case strings.Contains(cmd, "portal:security"):
			duration := "-1"
			if banChanged.Load() {
				duration = "600"
			}
			banned := "192.0.2.123"
			if unbanned.Load() {
				banned = ""
			}
			io.WriteString(out, strings.Join([]string{
				"127.0.0.1",
				"permitrootlogin prohibit-password\npasswordauthentication no\npubkeyauthentication yes\npermitemptypasswords no\nmaxauthtries 6\nx11forwarding no\nkbdinteractiveauthentication no",
				"Status for the jail: sshd\nTotal failed: 42\nTotal banned: 6\nBanned IP list: " + banned + "\nbantime: " + duration + "\nmaxretry: 4",
				"tcp LISTEN 0 512 0.0.0.0:443 0.0.0.0:*\nss\n", "admin pts/0 2026-12-29 12:00", "AppArmor Y",
			}, "\x00"))
		case strings.Contains(cmd, "portal:fail2ban-change"):
			if input == "unbanip\n192.0.2.123\n\n" && unbanned.CompareAndSwap(false, true) {
				return 0
			}
			if input != "bantime\n600\n-1\n" || !banChanged.CompareAndSwap(false, true) {
				return 75
			}
		case strings.Contains(cmd, "portal:network"):
			io.WriteString(out, sshtest.Network())
		case strings.Contains(cmd, "portal:firewall\n"):
			if i == 4 {
				ports := "8080/tcp"
				if runtimeOnly.Load() {
					ports += " 9001/tcp"
				}
				fmt.Fprintf(out, "22\x00firewalld\x00public\x00%s\x008000-8100/tcp\x00public (active)\n  ports: %s\n", ports, ports)
				return 0
			}
			io.WriteString(out, "22\x00ufw\x00Status: active\n22/tcp ALLOW IN Anywhere\n80/tcp ALLOW IN Anywhere\n8888/tcp LIMIT IN Anywhere\n")
			if !ruleRemoved.Load() {
				io.WriteString(out, "443/tcp ALLOW IN Anywhere\n443/tcp (v6) ALLOW IN Anywhere (v6)\n")
			}
			io.WriteString(out, "\x00dual")
		case strings.Contains(cmd, "portal:ufw-change"):
			if input != "remove\nallow\n443\ntcp\nany\ndual\n" || !ruleRemoved.CompareAndSwap(false, true) {
				return 75
			}
		case strings.Contains(cmd, "portal:firewalld-change"):
			if i != 4 || input != "public\n9001/tcp\nadd\nyes\nyes\n" || !runtimeOnly.CompareAndSwap(false, true) {
				return 75
			}
			return 74
		case strings.Contains(cmd, "portal:disk"):
			switch {
			case strings.Contains(cmd, "-type f"):
				io.WriteString(out, "3489660928\t./var/log/archive.tar\x00123456789\t./data/test.dat\x00\x00portal-status=0\x00")
			case input == "/var\n":
				io.WriteString(out, "4294967296\t./log\x005368709120\t.\x00\x00portal-status=0\x00")
			default:
				io.WriteString(out, "25769803776\t./var\x0012884901888\t./usr\x008589934592\t./home\x006442450944\t./opt\x003221225472\t./root\x001073741824\t./etc\x0066571993088\t.\x00\x00portal-status=0\x00")
			}
		default:
			return 127
		}
		return 0
	}
}
