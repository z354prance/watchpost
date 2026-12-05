package web

import (
	"testing"
	"time"
)

func TestICANNNotice(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		subj, text string
		round      int
		by         string
	}{
		{"ICANN Notice of Concern - 1st Compliance Notice [ ref:_00D1 ]", "Please respond by 10 December 2026 with the requested information.", 1, "2026-12-10"},
		{"2nd Notice: Abuse Report", "ICANN requests that you provide the following no later than December 14, 2026.", 2, "2026-12-14"},
		{"Third Notice", "Reply by 2026-12-12.", 3, "2026-12-12"},
		{"Notice of Breach of Registrar Accreditation Agreement", "must be cured by Monday, 4 January 2027", 4, ""},
		{"Whois inaccuracy complaint", "Respond by 1 January 2020.", 0, ""},
	}
	for _, c := range cases {
		r, by := icannNotice(c.subj, c.text, now)
		if r != c.round || by != c.by {
			t.Errorf("%q: got %d %q, want %d %q", c.subj, r, by, c.round, c.by)
		}
	}
	if !isICANN("compliance@icann.org") || !isICANN("a@notices.icann.org") || isICANN("x@noticann.org") {
		t.Error("isICANN")
	}
}

func TestTrusted(t *testing.T) {
	list := "fraud@firstnational.example\n@netcraft.example\nbank.example"
	for addr, want := range map[string]bool{
		"fraud@firstnational.example": true, "other@firstnational.example": false,
		"takedown@netcraft.example": true, "a@eu.bank.example": true, "a@notbank.example": false, "": false,
	} {
		if isTrusted(list, addr) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
}
