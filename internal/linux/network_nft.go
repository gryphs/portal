package linux

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Read libnftables JSON instead of parsing its human-rendered expressions.
// Comments, counters and arbitrary statement values never reach the API.
type nftObject map[string]any

func object(x any) nftObject { m, _ := x.(map[string]any); return m }
func literal(x any) string {
	switch v := x.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func parseNFT(data string) ([]*netTable, bool) {
	var rules struct{ Nftables []map[string]map[string]any }
	if len(data) > 2<<20 || json.Unmarshal([]byte(data), &rules) != nil || rules.Nftables == nil || len(rules.Nftables) > 24000 {
		return nil, false
	}
	tables := map[string]*netTable{}
	sets := map[string]map[string]any{}
	var ordered []*netTable
	for _, entry := range rules.Nftables {
		if len(entry) != 1 {
			return nil, false
		}
		for typ, x := range entry {
			if typ != "chain" && typ != "rule" && typ != "set" {
				continue
			}
			family := 0
			label := literal(x["family"])
			switch label {
			case "ip":
				family = 4
			case "ip6":
				family = 6
			case "inet":
			default:
				continue
			}
			if len(literal(x["table"])) > 128 || literal(x["table"]) == "" {
				return nil, false
			}
			key := label + " " + literal(x["table"])
			t := tables[key]
			if t == nil {
				t = newNetTable("nft "+key, family)
				tables[key] = t
				sets[key] = map[string]any{}
				ordered = append(ordered, t)
			}
			name := literal(x["name"])
			switch typ {
			case "set":
				sets[key]["@"+name] = x["elem"]
			case "chain":
				if name == "" || len(name) > 128 {
					return nil, false
				}
				if _, exists := t.chains[name]; exists {
					return nil, false
				}
				t.chains[name] = nil
				hook := literal(x["hook"])
				if hook == "input" || hook == "forward" || hook == "prerouting" && literal(x["type"]) == "nat" {
					policy := literal(x["policy"])
					if policy != "accept" && policy != "drop" {
						policy = "unknown"
					}
					t.hooks = append(t.hooks, netHook{name, hook, policy})
				}
			case "rule":
				chain := literal(x["chain"])
				if _, ok := t.chains[chain]; !ok {
					return nil, false
				}
				expr, ok := x["expr"].([]any)
				if !ok || len(expr) > 128 {
					return nil, false
				}
				r := nftRule(expr, sets[key])
				t.chains[chain] = append(t.chains[chain], r)
			}
		}
	}
	return ordered, true
}

func nftRule(expr []any, sets map[string]any) netRule {
	var r netRule
	for _, e := range expr {
		if len(object(e)) != 1 {
			r.uncertain = true
		}
		for key, value := range object(e) {
			x := object(value)
			switch key {
			case "match":
				r.nftMatch(x, sets)
				if r.action == "skip" {
					return r
				}
			case "accept", "drop", "return":
				r.action = key
			case "reject":
				r.action = "drop"
			case "jump", "goto":
				r.action, r.target = key, literal(x["target"])
			case "dnat":
				r.action = "dnat"
				ip, err := netip.ParseAddr(literal(x["addr"]))
				port := literal(x["port"])
				if err != nil || ip.Zone() != "" || !decimal(port, 1, 65535) {
					r.uncertain = true
				} else {
					r.dnat = netip.AddrPortFrom(ip, uint16(number(port)))
				}
			case "counter", "log":
			default:
				r.uncertain = true
			}
		}
	}
	if r.action == "" && !r.uncertain {
		r.action = "skip"
	}
	return r
}

func (r *netRule) nftMatch(m nftObject, sets map[string]any) {
	op := literal(m["op"])
	left := object(m["left"])
	val := m["right"]
	if strings.HasPrefix(literal(val), "@") {
		val = sets[literal(val)]
	}
	if set, ok := object(val)["set"]; ok {
		val = set
	}
	values, ok := val.([]any)
	if !ok {
		values = []any{val}
	}
	if len(values) == 0 || len(values) > 256 {
		r.uncertain = true
		return
	}
	field := literal(object(left["meta"])["key"])
	if payload := object(left["payload"]); payload != nil {
		field = literal(payload["field"])
		switch literal(payload["protocol"]) {
		case "ip":
			r.family = 4
		case "ip6":
			r.family = 6
		case "tcp", "udp":
			r.proto = literal(payload["protocol"])
		case "th":
		case "icmp", "icmpv6":
			r.action = "skip"
			return
		default:
			r.uncertain = true
			return
		}
	}
	if fib := object(left["fib"]); fib != nil && literal(fib["result"]) == "type" && literal(val) == "local" && op == "==" {
		if flags, ok := fib["flags"].([]any); ok && len(flags) == 1 && literal(flags[0]) == "daddr" {
			return
		}
	}
	if ct := object(left["ct"]); ct != nil {
		field = "ct " + literal(ct["key"])
	}
	if op != "==" && op != "in" && !(op == "!=" && (field == "iifname" || field == "oifname")) {
		r.uncertain = true
		return
	}
	v := literal(values[0])
	if len(values) > 1 && !slices.Contains([]string{"saddr", "daddr", "dport", "ct state"}, field) {
		r.uncertain = true
		return
	}
	switch field {
	case "saddr", "daddr":
		// Different match statements are a conjunction. Only members of
		// one set may safely be treated as alternatives.
		if field == "saddr" && len(r.src) > 0 || field == "daddr" && len(r.dst) > 0 {
			r.uncertain = true
			return
		}
		for _, x := range values {
			address := literal(x)
			if p := object(object(x)["prefix"]); p != nil {
				address = literal(p["addr"]) + "/" + literal(p["len"])
			}
			if _, ok := netPrefix(address); !ok {
				r.uncertain = true
				if field == "saddr" {
					r.src = nil
				} else {
					r.dst = nil
				}
				return
			}
			r.address(field == "saddr", address)
		}
	case "dport":
		if len(r.ports) != 0 {
			r.uncertain = true
			return
		}
		for _, x := range values {
			port := literal(x)
			if span, ok := object(x)["range"].([]any); ok && len(span) == 2 {
				port = literal(span[0]) + ":" + literal(span[1])
			}
			r.addPorts(port)
			if len(r.ports) == 0 {
				return
			}
		}
	case "l4proto", "protocol", "nexthdr":
		switch v {
		case "tcp", "6":
			r.proto = "tcp"
		case "udp", "17":
			r.proto = "udp"
		case "icmp", "icmpv6", "ipv6-icmp", "1", "58", "esp", "ah", "sctp":
			r.action = "skip"
		default:
			r.uncertain = true
		}
	case "nfproto":
		switch v {
		case "ipv4", "2":
			r.family = 4
		case "ipv6", "10":
			r.family = 6
		default:
			r.uncertain = true
		}
	case "ct status":
		if v == "dnat" {
			r.dnatOnly = true
		} else {
			r.uncertain = true
		}
	case "ct state":
		if !slices.ContainsFunc(values, func(item any) bool { return literal(item) == "new" }) {
			for _, item := range values {
				if !slices.Contains([]string{"invalid", "established", "related", "untracked"}, literal(item)) {
					r.uncertain = true
					return
				}
			}
			r.action = "skip"
		}
	case "iifname", "oifname":
		if !devicePattern.MatchString(strings.TrimSuffix(v, "*")) {
			r.uncertain = true
			return
		}
		if strings.HasSuffix(v, "*") {
			v = strings.TrimSuffix(v, "*") + "+"
		}
		if op == "!=" {
			v = "!" + v
		}
		if field == "iifname" {
			r.in = v
		} else {
			r.out = v
		}
	default:
		r.uncertain = true
	}
}
