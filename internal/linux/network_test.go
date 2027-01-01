package linux

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"portal/internal/sshtest"
)

func sampleNetwork(t *testing.T, data map[string]string) NetworkReport {
	t.Helper()
	var response strings.Builder
	for _, key := range netSections {
		value, ok := data[key]
		if !ok {
			switch key {
			case "addresses":
				value = "A eth0 203.0.113.12/24\nA eth0 2001:db8:1::1/64\nA docker0 172.18.0.1/16"
			case "routes":
				value = "default via 203.0.113.1 dev eth0"
			case "listeners":
				value = "L 4 tcp 0.0.0.0:3306 0 128 -"
			default:
				response.WriteString("\n#exit 127\n\x00")
				continue
			}
		}
		response.WriteString(value + "\n#exit 0\n\x00")
	}
	r, err := parseNetwork([]byte(response.String() + "end"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func checkReach(t *testing.T, e NetworkEndpoint, wan, lan string) {
	t.Helper()
	if e.External != wan || e.Internal != lan {
		t.Fatalf("expected WAN %s, LAN %s, got %+v", wan, lan, e)
	}
}

func TestNetworkFixture(t *testing.T) {
	r, err := Network(&stub{data: sshtest.Network()})
	if err != nil || len(r.Endpoints) != 9 {
		t.Fatal(err, r)
	}
	byPort := map[int]NetworkEndpoint{}
	for _, e := range r.Endpoints {
		byPort[e.Port] = e
	}
	checkReach(t, byPort[80], "unbound", "open")
	checkReach(t, byPort[22], "open", "open")
	checkReach(t, byPort[53], "unbound", "limited")
	checkReach(t, byPort[3306], "blocked", "limited")
	checkReach(t, byPort[6379], "local", "local")
	checkReach(t, byPort[8080], "unknown", "unknown")
	checkReach(t, byPort[8443], "open", "limited")
	checkReach(t, byPort[9090], "blocked", "blocked")
	http, proxy, dns := byPort[443], byPort[8443], byPort[53]
	if len(http.Owners) != 2 || http.Owners[0].Version != processVersion("535", "102", sshtest.NetworkBoot) ||
		*http.Traffic.Upload != 220000 || *http.Traffic.Download != 9250 || http.Traffic.External != 1 || http.Traffic.Internal != 1 || *http.Traffic.Received != 6246792 || *http.Traffic.Sent != 27042124 ||
		dns.Traffic.Internal != 1 || *dns.Traffic.Sent != 144 || byPort[6379].Traffic.Local != 1 || proxy.Listening ||
		proxy.Forward != "172.18.0.3:80" || proxy.Owners[0].Name != "httpd" || len(byPort[3306].Sources) != 2 {
		t.Fatal(r)
	}
	out, _ := json.Marshal(r)
	for _, s := range []string{"198.51.100.27", "office", "--dport", sshtest.NetworkBoot} {
		if bytes.Contains(out, []byte(s)) {
			t.Fatal("raw data in response", s)
		}
	}
}

func TestNetworkSourceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		label, rules, wan, lan string
	}{
		{"deny all", "-A INPUT -j REJECT", "blocked", "blocked"},
		{"ordered deny", "-A INPUT -s 10.0.0.0/8 -j DROP\n-A INPUT -s 10.0.0.2/32 -j ACCEPT", "blocked", "blocked"},
		{"single private exception", "-A INPUT -s 10.0.0.2/32 -j ACCEPT\n-A INPUT -j DROP", "blocked", "limited"},
		{"docker", "-A INPUT -i docker0 -p tcp -m multiport --dports 3300:3310,8080 -j ACCEPT", "blocked", "limited"},
		{"not all 172", "-A INPUT -s 172.32.0.9 -j ACCEPT", "limited", "blocked"},
		{"direct neighbor", "-A INPUT -s 203.0.113.88 -j ACCEPT", "blocked", "limited"},
		{"public exception", "-A INPUT -s 198.51.100.19/32 -j ACCEPT", "limited", "blocked"},
		{"overlap", "-A INPUT -s 172.16.0.0/11 -j ACCEPT", "limited", "limited"},
		{"new flows", "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n-A INPUT -s 172.31.0.0/16 -p tcp --dport 3306 -j ACCEPT", "blocked", "limited"},
		{"return", "-A INPUT -j sub\n-A sub -s 10.0.0.0/8 -j RETURN\n-A sub -j DROP\n-A INPUT -j ACCEPT", "blocked", "limited"},
		{"unknown target", "-A INPUT -p tcp --dport 3306 -j UNKNOWN\n-A INPUT -j ACCEPT", "unknown", "unknown"},
		{"irrelevant", "-A INPUT -p udp -j UNKNOWN\n-A INPUT -p tcp --dport 3307 -j UNKNOWN\n-A INPUT -j ACCEPT", "open", "open"},
		{"cycle", "-A INPUT -j sub\n-A sub -j sub", "unknown", "unknown"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := sampleNetwork(t, map[string]string{"ipv4": "*filter\n:INPUT DROP [0:0]\n:sub - [0:0]\n" + tc.rules + "\nCOMMIT"})
			checkReach(t, r.Endpoints[0], tc.wan, tc.lan)
		})
	}
}

func TestNetworkNFT(t *testing.T) {
	nft := `{"nftables":[
	{"chain":{"family":"inet","table":"f","name":"in","hook":"input","policy":"drop"}},
	{"chain":{"family":"inet","table":"f","name":"db"}},
	{"set":{"family":"inet","table":"f","name":"lan","elem":[{"prefix":{"addr":"172.17.0.0","len":16}},"10.0.2.6"]}},
	{"rule":{"family":"inet","table":"f","chain":"in","expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},
	{"rule":{"family":"inet","table":"f","chain":"in","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[443,{"range":[3300,3310]}]}}},{"jump":{"target":"db"}}]}},
	{"rule":{"family":"inet","table":"f","chain":"db","expr":[{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@lan"}},{"counter":null},{"accept":null}]}},
	{"rule":{"family":"inet","table":"f","chain":"db","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":{"prefix":{"addr":"fd00::","len":8}}}},{"accept":null}]}}
	]}`
	data := map[string]string{"nft": nft, "listeners": "L 6 tcp *:3306 0 4096 dual\nL 6 tcp [::]:443 0 128 only\nL 4 udp *:53 0 0 -"}
	r := sampleNetwork(t, data)
	checkReach(t, r.Endpoints[0], "blocked", "blocked")
	checkReach(t, r.Endpoints[1], "blocked", "limited")
	checkReach(t, r.Endpoints[2], "blocked", "limited")
	if len(r.Endpoints[2].Sources) != 3 || !slices.Contains(r.Endpoints[2].Sources, "fd00::/8") {
		t.Fatal(r)
	}
	data["ipv4"] = "*filter\n:INPUT DROP [0:0]\nCOMMIT"
	r = sampleNetwork(t, data)
	if len(r.Endpoints[2].Sources) != 1 {
		t.Fatal("ignored second filter", r)
	}
	data["nft"] = strings.Replace(nft, `"@lan"`, `"@missing"`, 1)
	delete(data, "ipv4")
	data["listeners"] = "L 4 tcp *:3306 0 128 -"
	checkReach(t, sampleNetwork(t, data).Endpoints[0], "unknown", "unknown")
}

func TestNetworkFallback(t *testing.T) {
	for _, data := range []map[string]string{
		{"ufw": "Status: active\nDefault: deny (incoming), allow (outgoing)\n3306/tcp ALLOW IN 10.0.4.0/24\n3306/tcp ALLOW IN 172.18.0.7\n3306/tcp (v6) ALLOW IN Anywhere (v6)"},
		{"firewalld": "public\npublic (active)\n  target: default\n  ports: 80/tcp 443/tcp\n  rich rules:\n    rule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"3306\" protocol=\"tcp\" accept"},
	} {
		checkReach(t, sampleNetwork(t, data).Endpoints[0], "blocked", "limited")
	}
	for _, data := range []map[string]string{
		{}, {"ipv4": "*filter\n:INPUT ACCEPT [0:0]"}, {"nft": "bad"}, {"ufw": "Status: inactive"},
		{"ipv4": "*filter\n:INPUT DROP [0:0]", "nft": `{"nftables":[]}`},
		{"ipv4": "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT", "nft": "bad"},
		{"firewalld": "public\npublic (active)\n  target: ACCEPT\ntrusted (active)\n  target: DROP"},
	} {
		checkReach(t, sampleNetwork(t, data).Endpoints[0], "unknown", "unknown")
	}
	r := sampleNetwork(t, map[string]string{"addresses": "A eth0 10.2.0.4/24", "nft": `{"nftables":[]}`})
	checkReach(t, r.Endpoints[0], "unbound", "open")
	if r.Endpoints[0].Traffic != nil {
		t.Fatal("unknown traffic rendered as zero")
	}
	if _, err := parseNetwork([]byte("truncated")); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
}

func TestNetworkScript(t *testing.T) {
	// All collection tools are stand-ins. Only read the test's own stat and
	// boot ID to verify the real awk field mapping and process identity.
	dir := t.TempDir()
	for name, body := range map[string]string{
		"ip": `case "$*" in *addr*) echo "2: eth0 inet 203.0.113.1/24 brd 203.0.113.255 scope global eth0";; esac`,
		"ss": fmt.Sprintf(`case "$*" in
		*established*) echo '0 0 203.0.113.1:3306 10.0.1.3:5678 cubic sk:30c bytes_received:400 bytes_sent:778';;
		*-4*) echo 'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("test",pid=%d,fd=8))';;
		esac`, os.Getpid()),
		"nft":  `echo '{"nftables":[]}'`,
		"lsns": "exit 77", "iptables-save": "exit 77", "ip6tables-save": "exit 77",
		"ipset": "exit 127", "conntrack": "exit 77", "ufw": "exit 127", "firewall-cmd": "exit 127",
	} {
		if err := os.WriteFile(dir+"/"+name, []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "set -f\n"+networkScript)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	r, err := parseNetwork(out)
	if err != nil || len(r.Endpoints) != 1 || len(r.Endpoints[0].Owners) != 1 {
		t.Fatalf("%v %+v %q", err, r, out)
	}
	e := r.Endpoints[0]
	checkReach(t, e, "open", "open")
	if e.Owners[0].PID != uint64(os.Getpid()) || e.Owners[0].Version == "" || *e.Traffic.Received != 400 || *e.Traffic.Sent != 778 || e.Traffic.Upload == nil || *e.Traffic.Upload != 0 {
		t.Fatalf("%+v %q", e, out)
	}
	stat, _ := os.ReadFile("/proc/self/stat")
	ticks := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[19]
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e.Owners[0].Version != processVersion(strconv.Itoa(os.Getpid()), ticks, strings.TrimSpace(string(boot))) {
		t.Fatal("incorrect identity")
	}
}

func TestNetworkAddressSetAndTruncation(t *testing.T) {
	input := map[string]string{
		"ipv4":  "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m set --match-set office src --dport 3306 -j ACCEPT\nCOMMIT",
		"ipset": "create office hash:net family inet hashsize 1024\nadd office 172.16.0.0/12\nadd office 10.1.1.4",
	}
	checkReach(t, sampleNetwork(t, input).Endpoints[0], "blocked", "limited")
	input["ipset"] += "\nadd office 10.1.1.5 nomatch"
	checkReach(t, sampleNetwork(t, input).Endpoints[0], "unknown", "unknown")
	raw := strings.Replace(sshtest.Network(), "COMMIT\n#exit 0\n\x00*filter", "COMMIT\n\x00*filter", 1)
	report, err := parseNetwork([]byte(raw))
	if err != nil || report.Coverage["ipv4"] != Partial {
		t.Fatal(err, report.Coverage)
	}
	checkReach(t, report.Endpoints[0], "unknown", "unknown")
}

func TestNetworkProcFallback(t *testing.T) {
	r := sampleNetwork(t, map[string]string{
		"listeners": "K tcp 0100007F:0CEA 1\nK udp 00000000000000000000000001000000:0035 1\nK tcp C0A80001:01BB 256",
	})
	if len(r.Endpoints) != 3 || r.Coverage["listeners"] != Partial || r.Endpoints[0].Address != "::1" ||
		r.Endpoints[1].Address != "192.168.0.1" || r.Endpoints[2].Address != "127.0.0.1" || !r.Endpoints[2].NoQueues {
		t.Fatal(r)
	}
	checkReach(t, r.Endpoints[0], "local", "local")
}

func TestNetworkForwarding(t *testing.T) {
	const mapping = "-A PREROUTING -p tcp -m tcp --dport 3306 -j DNAT --to-destination 172.18.0.3:3306"
	const filter = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -m conntrack --ctstate DNAT -j ACCEPT\n-A FORWARD -m conntrack --ctstate DNAT -j ACCEPT\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n"
	const allow = `{"nftables":[{"chain":{"family":"inet","table":"f","name":"in","hook":"input","policy":"drop"}},{"rule":{"family":"inet","table":"f","chain":"in","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"10.12.0.3"}},{"accept":null}]}}]}`
	data := map[string]string{
		"listeners":  "",
		"routes":     "forward 4 1\ndefault via 203.0.113.1 dev eth0",
		"ipv4":       filter + mapping + "\nCOMMIT",
		"namespaces": "N 123\nA eth0 172.18.0.3/16\nL 4 tcp *:3306 0 128 -\nP 820 17 mysql\nF " + allow,
	}
	// A reachable FORWARD rule is still subject to the backend filter.
	e := sampleNetwork(t, data).Endpoints[0]
	checkReach(t, e, "blocked", "limited")
	if e.Listening || len(e.Owners) != 1 || !slices.Contains(e.Sources, "10.12.0.3/32") {
		t.Fatal(e)
	}
	data["routes"] = "forward 4 0"
	checkReach(t, sampleNetwork(t, data).Endpoints[0], "unknown", "unknown")
	data["ipv4"] = filter + mapping + "\n" + strings.Replace(mapping, "172.18.0.3", "172.18.0.4", 1) + "\nCOMMIT"
	e = sampleNetwork(t, data).Endpoints[0]
	checkReach(t, e, "unknown", "unknown")
	if e.Forward != "multiple" || e.Owners == nil || len(e.Owners) != 0 {
		t.Fatal("ambiguous DNAT must expose an empty owner array", e)
	}
	// Traffic excluded by PREROUTING falls back to the real host socket.
	delete(data, "namespaces")
	data["listeners"] = "L 4 tcp *:3306 0 128 -\nP 821 19 proxy"
	data["tcp"] = "T 127.0.0.1:3306 127.0.0.1:50232 100 200"
	data["routes"] = "forward 4 1"
	data["ipv4"] = filter + strings.Replace(mapping, "-p tcp", "-s 10.1.1.5/32 -p tcp", 1) + "\nCOMMIT"
	e = sampleNetwork(t, data).Endpoints[0]
	checkReach(t, e, "blocked", "limited")
	if !e.Listening || len(e.Owners) != 1 || e.Owners[0].Name != "proxy" || e.Traffic == nil || e.Traffic.Local != 1 {
		t.Fatal(e)
	}
}

func TestNetworkFlowAttribution(t *testing.T) {
	r := sampleNetwork(t, map[string]string{
		"listeners": "L 4 udp 0.0.0.0:53 0 0 -\nL 4 tcp 0.0.0.0:80 0 128 -\nL 4 tcp 203.0.113.12:80 0 128 -\nL 6 tcp *:443 0 511 dual",
		"tcp":       "T 203.0.113.12:80 198.51.100.1:5000 30 10\nT [::ffff:203.0.113.12]:443 [::ffff:172.18.0.3]:5090 45 13",
		"udp":       "U 198.51.100.20 53 203.0.113.12 76 129\nU 203.0.113.12 53 172.18.0.3 84 207",
	})
	if len(r.Endpoints) != 4 || r.Endpoints[0].Traffic.Internal != 1 || r.Endpoints[0].Traffic.Local != 0 ||
		*r.Endpoints[0].Traffic.Received != 84 || r.Endpoints[1].Traffic.External != 0 ||
		r.Endpoints[2].Traffic.External != 1 || r.Endpoints[3].Traffic.Internal != 1 {
		t.Fatal("misattributed socket counters", r)
	}
}
