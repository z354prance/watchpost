package web

import (
	"testing"
	"time"
)

func TestLookupHealth(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	c := &Case{Kind: "domain", Target: "Example.COM"}
	lookups := []Lookup{ // newest first
		{ID: 9, Kind: "dns", Target: "example.com", Status: "running", StartedAt: now.Add(-10 * time.Minute)},
		{ID: 8, Kind: "rdap", Target: "example.com", Status: "done", StartedAt: now.Add(-8 * 24 * time.Hour)},
		{ID: 7, Kind: "dns", Target: "example.com", Status: "done", StartedAt: now.Add(-time.Hour)},
		{ID: 6, Kind: "network", Target: "192.0.2.10", Status: "failed", Error: "timeout", StartedAt: now.Add(-time.Hour)},
		{ID: 5, Kind: "dns", Target: "www.example.com", Status: "done", StartedAt: now.Add(-time.Minute)},
	}
	h := lookupHealth(c, lookups, []Subdomain{{Name: "www.example.com"}, {Name: "mail.example.com"}}, now)
	got := map[string]string{}
	for _, tg := range h.Targets {
		for _, cell := range tg.Cells {
			got[tg.Target+"/"+cell.Kind] = cell.State
		}
	}
	want := map[string]string{
		"example.com/dns":      "stuck", // the newest run decides, and it hung
		"example.com/rdap":     "stale",
		"www.example.com/dns":  "current",
		"mail.example.com/dns": "missing",
		"192.0.2.10/network":   "failed", // looked up from the case: only kinds that were run
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected cells: %v", got)
	}
	if h.Targets[0].Role != "Case target" || h.Retry != 4 || h.Failed != 2 || h.Stale != 1 || h.Missing != 1 || h.Current != 1 {
		t.Errorf("summary = %+v", h)
	}
}
