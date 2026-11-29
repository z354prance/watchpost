package web

import (
	"strings"
	"testing"
)

func TestEvaluateTakedown(t *testing.T) {
	live := tdSnapshot{DNSOK: true, Resolves: true, IPs: []string{"198.51.100.7"}, RDAPOK: true, Registered: true, Statuses: []string{"active"}, Network: "EXAMPLE-HOST"}
	cases := []struct {
		name       string
		base, prev *tdSnapshot
		cur        tdSnapshot
		state, has string
	}{
		{"first check live", nil, nil, live, "live", "Resolves to 198.51.100.7"},
		{"both lookups failed", &live, &live, tdSnapshot{}, "unknown", "unavailable"},
		{"dns failed alone is not down", &live, &live, tdSnapshot{RDAPOK: true, Registered: true}, "live", "DNS unavailable"},
		{"stops resolving", &live, &live, tdSnapshot{DNSOK: true, RDAPOK: true, Registered: true}, "down", "No longer resolves"},
		{"client hold", &live, &live, tdSnapshot{DNSOK: true, Resolves: true, IPs: live.IPs, RDAPOK: true, Registered: true, Statuses: []string{"client hold"}}, "down", "registrar hold"},
		{"deleted", &live, &live, tdSnapshot{DNSOK: true, RDAPOK: true, Registered: false}, "down", "No longer registered"},
		{"never in RDAP is not a takedown", &tdSnapshot{DNSOK: true, Resolves: true, IPs: live.IPs, RDAPOK: true}, nil,
			tdSnapshot{DNSOK: true, Resolves: true, IPs: live.IPs, RDAPOK: true}, "live", "Resolves"},
		{"moved network", &live, &live, tdSnapshot{DNSOK: true, Resolves: true, IPs: []string{"203.0.113.9"}, RDAPOK: true, Registered: true, Network: "OTHER-NET"}, "moved", "OTHER-NET (was EXAMPLE-HOST)"},
		{"moved ip same network", &live, &live, tdSnapshot{DNSOK: true, Resolves: true, IPs: []string{"198.51.100.8"}, RDAPOK: true, Registered: true, Network: "EXAMPLE-HOST"}, "moved", "198.51.100.8"},
		{"already down at start", &tdSnapshot{DNSOK: true}, nil, tdSnapshot{DNSOK: true}, "down", "wasn't resolving"},
	}
	for _, c := range cases {
		state, detail := evaluateTakedown(c.base, c.prev, c.cur)
		if state != c.state || !strings.Contains(detail, c.has) {
			t.Errorf("%s: got %q %q, want %q containing %q", c.name, state, detail, c.state, c.has)
		}
	}
}

func TestTakedownTarget(t *testing.T) {
	for kind, want := range map[string][2]string{
		"domain": {"Login.Example.com", "login.example.com"},
		"url":    {"https://evil.example.net/path?x=1", "evil.example.net"},
		"email":  {"phisher@bad.example.org", "bad.example.org"},
		"ip":     {"192.0.2.1", ""},
	} {
		got, ok := takedownTarget(&Case{Kind: kind, Target: want[0]})
		if got != want[1] || ok != (want[1] != "") {
			t.Errorf("%s: got %q %v", kind, got, ok)
		}
	}
}
