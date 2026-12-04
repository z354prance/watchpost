package web

import (
	"testing"
	"time"
)

func TestRequestType(t *testing.T) {
	cases := []struct {
		subj, text, from string
		cats             []string
		want             string
	}{
		{"Records request", "Please provide subscriber info.", "Det. Smith <smith@police.example.gov>", nil, "law_enforcement"},
		{"Subpoena for example.com", "", "a@lawfirm.example", nil, "law_enforcement"},
		{"Your account", "The police have fined you, pay now", "x@phish.example", []string{"phishing"}, "abuse_report"},
		{"Disclosure", "We submit a request for disclosure of registrant data under GDPR.", "a@brand.example", nil, "data_request"},
		{"Cease and desist", "Our client owns the mark.", "a@lawfirm.example", nil, "legal_request"},
		{"Phishing site", "Please take down this page.", "a@bank.example", []string{"phishing"}, "takedown_request"},
		{"Phishing site", "This page steals logins.", "a@bank.example", []string{"phishing"}, "abuse_report"},
		{"Hello", "Your site is slow.", "a@b.example", nil, "complaint"},
	}
	for _, c := range cases {
		if got := requestType(c.subj, c.text, c.from, c.cats); got != c.want {
			t.Errorf("%q: got %s, want %s", c.subj, got, c.want)
		}
	}
}

func TestAddWorkingDays(t *testing.T) {
	fri := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	if got := addWorkingDays(fri, 1).Format("2006-01-02"); got != "2026-12-07" {
		t.Errorf("Friday + 1 = %s, want Monday 2026-12-07", got)
	}
	if got := addWorkingDays(fri, 5).Format("2006-01-02"); got != "2026-12-11" {
		t.Errorf("Friday + 5 = %s", got)
	}
}

func TestOurRegistrar(t *testing.T) {
	list := "Epik\n617\n# comment"
	for _, c := range []struct {
		name, id string
		want     bool
	}{
		{"Epik LLC", "", true}, {"EPIK, Inc.", "", true}, {"Other Registrar", "617", true},
		{"Other Registrar", "6170", false}, {"Namecheap, Inc.", "1068", false}, {"", "", false},
	} {
		if got := ourRegistrar(list, c.name, c.id); got != c.want {
			t.Errorf("%q/%s: got %v", c.name, c.id, got)
		}
	}
}
