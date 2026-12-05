package web

import (
	"testing"

	"github.com/z354prance/watchpost/internal/bronkra"
)

func TestSimilarity(t *testing.T) {
	draft := "Hello,\n\nThank you for your report about bad.example. We have received it and are reviewing it under our policies. We will take appropriate action if a violation is confirmed.\n\nRegards,\nEpik Abuse Team"
	sent := "Hi there,\r\n\r\nThank you for your report about bad.example. We have received it and are reviewing it under our policies. We will take appropriate action if a violation is confirmed.\r\n\r\nRegards,\r\nEpik Abuse Team\r\n\r\nOn Dec 4, 2026, Alice <alice@bank.example> wrote:\r\n> the site is phishing"
	if s := similarity(draft, sent); s < sentSure {
		t.Errorf("same reply with a changed greeting and a quote: %.2f", s)
	}
	edited := "Hello,\n\nThanks. We looked at bad.example and suspended it this morning after confirming the phishing page.\n\nRegards,\nEpik Abuse Team"
	if s := similarity(draft, edited); s >= sentMaybe {
		t.Errorf("a different message scored %.2f", s)
	}
	if similarity("", sent) != 0 {
		t.Error("empty draft")
	}
}

func TestSentFolder(t *testing.T) {
	for name, want := range map[string]bool{"Sent": true, "Sent Items": true, "sent mail": true, "Inbox": false, "Sent-old": false} {
		if isSentFolder(bronkra.Folder{Name: name}) != want {
			t.Errorf("%q", name)
		}
	}
	if !isSentFolder(bronkra.Folder{Path: "/abuse@epik.com/Sent Items"}) {
		t.Error("path")
	}
}

func TestNextStep(t *testing.T) {
	c := &Case{Kind: "domain", Status: "investigating", AssigneeID: 1, Tags: []string{"our-registrar"}}
	if got := nextStep(c, &caseFacts{}, "2026-12-05"); got != "Capture evidence (a screenshot) before acting." {
		t.Error(got)
	}
	if got := nextStep(c, &caseFacts{Evidence: 1}, "2026-12-05"); got[:5] != "Ours:" {
		t.Error(got)
	}
	c.Tags = []string{"icann-notice"}
	c.DueOn = "2026-12-04"
	if got := nextStep(c, &caseFacts{}, "2026-12-05"); got != "Reply to ICANN Compliance (overdue since 2026-12-04)." {
		t.Error(got)
	}
	if got := nextStep(c, &caseFacts{Takedown: "confirmed"}, "2026-12-05"); got != "It appears taken down: confirm and close." {
		t.Error(got)
	}
}

func TestGenericSignal(t *testing.T) {
	for _, c := range []struct {
		kind, value string
		want        bool
	}{
		{"ns", "ns1.cloudflare.com ns2.cloudflare.com", true}, {"ns", "ns1.shoe-dns.example ns2.shoe-dns.example", false},
		{"ip", "104.21.3.4", true}, {"ip", "185.234.72.19", false}, {"ip", "2606:4700::1", true},
		{"registrant", "redacted@privacy.example", true}, {"registrant", "badguy@mail.example", false},
	} {
		if genericSignal(c.kind, c.value) != c.want {
			t.Errorf("%s %s", c.kind, c.value)
		}
	}
}
