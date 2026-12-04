package web

import "testing"

func TestIsInternal(t *testing.T) {
	for _, x := range []string{"jane@epik.com", "legal@corporatetools.com", "a@mail.domainregistry.com", "corporatetools.com", "EPIK.COM"} {
		if !isInternal(x) {
			t.Errorf("%s should be internal", x)
		}
	}
	for _, x := range []string{"x@notepik.com", "x@epik.com.evil.example", "abuse@registrar.example", "", "corporatetools.co"} {
		if isInternal(x) {
			t.Errorf("%s should not be internal", x)
		}
	}
	t.Setenv("INTERNAL_DOMAINS", "example.org, other.test")
	if !isInternal("a@b.example.org") || isInternal("a@epik.com") {
		t.Error("INTERNAL_DOMAINS should replace the defaults")
	}
}

func TestForwardedReporter(t *testing.T) {
	cases := map[string]string{
		// Outlook
		"FYI, see below.\n\n________________________________\nFrom: Brand Protection <reports@vendor.example>\nSent: Wednesday, December 3, 2026 9:14 AM\nTo: abuse@epik.com\nSubject: Phishing\n\nThe site...": "reports@vendor.example",
		// Outlook with mailto and bold markers
		"Please handle.\n\n**From:** Jane Doe [mailto:jane@isp.example]\n**Sent:** Monday\n": "jane@isp.example",
		// Gmail
		"---------- Forwarded message ---------\nFrom: CERT Team <cert@cert.example>\nDate: Wed, Dec 3, 2026\nSubject: x\n": "cert@cert.example",
		// Forwarded twice inside the company: the outside reporter wins.
		"From: Legal <legal@corporatetools.com>\nSent: Tue\n\nFrom: Bob <bob@epik.com>\nSent: Mon\n\nFrom: \"Police\" <unit7@police.example>\nDate: Mon\n": "unit7@police.example",
		// Quoted with "> "
		"> From: someone@outside.example\n> Date: Mon\n": "someone@outside.example",
		// Written internally, no forward.
		"Hi team, legal needs a reply on the matter below by Friday.\nThanks": "",
	}
	for body, want := range cases {
		if _, got := forwardedReporter(body); got != want {
			t.Errorf("forwardedReporter(%q) = %q, want %q", body[:min(len(body), 60)], got, want)
		}
	}
}
