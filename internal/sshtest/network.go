package sshtest

import "strings"

const NetworkBoot = "00000000-0000-0000-0000-000000000001"

// Network is a synthetic response, never derived from the machine running
// the tests. The browser's process fixture uses the same boot ID and ticks.
func Network() string {
	return strings.Join([]string{
		NetworkBoot,
		"L 4 tcp 0.0.0.0:22 0 128 -\nP 23 304 sshd\n" +
			"L 4 tcp 0.0.0.0:443 0 511 -\nP 535 102 nginx\nP 536 103 nginx\n" +
			"L 4 tcp 0.0.0.0:3306 0 150 -\nP 636 112 mysqld\n" +
			"L 4 udp 172.18.0.1:53 0 0 -\nP 741 401 dnsmasq\n" +
			"L 4 tcp 127.0.0.1:6379 0 128 -\nP 617 102 cache-sync\n" +
			"L 6 tcp [::]:8080 0 256 only\nP 941 210 api\n" +
			"L 4 tcp 0.0.0.0:9090 0 128 -",
		"A lo 127.0.0.1/8\nA eth0 203.0.113.8/24\nA eth0 2001:db8:1::1/64\nA docker0 172.18.0.1/16",
		"forward 4 1\ndefault via 203.0.113.1 dev eth0",
		"T 203.0.113.8:443 198.51.100.27:50923 6245672 27038121 9244 219992\nT 203.0.113.8:443 10.1.1.5:52166 1120 4003 6 8\n" +
			"T 203.0.113.8:22 192.168.3.8:48593 1300 44444 80 546\nT 172.18.0.1:3306 172.18.0.2:53001 201123 540321 5813 15276\n" +
			"T 127.0.0.1:6379 127.0.0.1:53001 2048 400 0 0",
		"U 172.18.0.1 53 172.18.0.3 89 144",
		"N 4026532020\nA eth0 172.18.0.3/16\nL 4 tcp 0.0.0.0:80 0 128 -\nP 861 205 httpd\nF {\"nftables\":[]}",
		`{"nftables":[]}`,
		"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n" +
			"-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m multiport --dports 22,443 -j ACCEPT\n" +
			"-A INPUT -p tcp --dport 3306 -s 172.18.0.0/16 -j ACCEPT\n" +
			"-A INPUT -p tcp --dport 3306 -s 10.1.1.5/32 -j ACCEPT\n" +
			"-A INPUT -p udp --dport 53 -i docker0 -j ACCEPT\n" +
			"-A FORWARD -p tcp -d 172.18.0.3/32 --dport 80 -j ACCEPT\nCOMMIT\n" +
			"*nat\n:PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n" +
			"-A DOCKER ! -i docker0 -p tcp --dport 8443 -j DNAT --to-destination 172.18.0.3:80\nCOMMIT",
		"*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 8080 -m set --match-set office src -j ACCEPT\nCOMMIT",
		"Status: inactive", "", "",
	}, "\n#exit 0\n\x00") + "\n#exit 0\n\x00end"
}
