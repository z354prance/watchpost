package investigate

import (
	"strings"
	"testing"
)

func TestNormalizeSubject(t *testing.T) {
	for in, want := range map[string]string{
		"Re: RE: Fwd: Phishing on evil.example":   "phishing on evil.example",
		"[EXTERNAL] Re: Phishing on evil.example": "phishing on evil.example",
		"AW: SV:  Phishing   on evil.example":     "phishing on evil.example",
		"Re[2]: Phishing on evil.example":         "phishing on evil.example",
		"CAUTION: Re: Phishing on evil.example":   "phishing on evil.example",
		"Phishing on evil.example":                "phishing on evil.example",
		"Reports on evil.example":                 "reports on evil.example",
	} {
		if got := NormalizeSubject(in); got != want {
			t.Errorf("NormalizeSubject(%q) = %q, want %q", in, got, want)
		}
	}
	if !LooksLikeReply("[EXTERNAL] RE: x") || LooksLikeReply("Fwd: x") || LooksLikeReply("Report x") {
		t.Error("LooksLikeReply")
	}
}

func TestThreadIndexRoot(t *testing.T) {
	a := ThreadIndexRoot("AdlDp9kqxFk9yM1fT7GJ3V0b8Zy1bA==")
	b := ThreadIndexRoot("AdlDp9kqxFk9yM1fT7GJ3V0b8Zy1bAABBBBCCCC=")
	if a == "" || a != b {
		t.Errorf("roots %q %q", a, b)
	}
	if ThreadIndexRoot("short") != "" {
		t.Error("short accepted")
	}
}

func TestUnwrapLink(t *testing.T) {
	for in, want := range map[string]string{
		"https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin&data=05": "https://evil.example/login",
		"https://urldefense.com/v3/__https://evil.example/pay__;!!abc":                                   "https://evil.example/pay",
		"https://www.google.com/url?q=https://evil.example/x&sa=D":                                       "https://evil.example/x",
		"https://evil.example/a": "https://evil.example/a",
	} {
		if got := UnwrapLink(in); got != want {
			t.Errorf("UnwrapLink(%q) = %q", in, got)
		}
	}
}

func TestFindReported(t *testing.T) {
	subject := "Phishing site impersonating Brand"
	fresh := `Hello,

The site hxxps://login-brand-secure[.]example/verify is phishing our customers.
It also redirects through cdn.tracker.example. Please contact us at support@reporter.example.
Screenshot attached: shot.png

Thanks, Jane
https://www.linkedin.com/in/jane`
	links := []string{"https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Flogin-brand-secure.example%2Fverify%3Fa%3D1"}
	got := FindReported(subject, fresh, fresh, links, []string{"jane@reporter.example", "abuse@brand.example", "brand.example"})
	if len(got.Domains) == 0 || got.Domains[0] != "login-brand-secure.example" {
		t.Fatalf("domains = %v", got.Domains)
	}
	for _, d := range got.Domains {
		if strings.HasSuffix(d, "reporter.example") || strings.HasSuffix(d, "brand.example") && d != "login-brand-secure.example" || d == "shot.png" {
			t.Errorf("should be left out: %s (all %v)", d, got.Domains)
		}
	}
	if len(got.URLs) < 2 || got.URLs[0] != "https://login-brand-secure.example/verify" {
		t.Errorf("urls = %v", got.URLs)
	}
	if d := got.Domains[len(got.Domains)-1]; d != "www.linkedin.com" {
		t.Errorf("signature link should rank last: %v", got.Domains)
	}
	r := FindReported("Spam from 45.33.32.156", "Source 8.8.4.4 and 10.0.0.1 and 192.0.2.5", "", nil, nil)
	if len(r.IPs) != 2 || r.IPs[0] != "45.33.32.156" || r.IPs[1] != "8.8.4.4" {
		t.Errorf("ips = %v", r.IPs)
	}
	if c := AbuseCategories(subject + " " + fresh); len(c) == 0 || c[0] != "phishing" {
		t.Errorf("categories = %v", c)
	}
}

func TestFindReportedRealCases(t *testing.T) {
	// A takedown request naming a defanged site, from a brand-protection
	// vendor whose message is full of the brand's own domain.
	subject := "Takedown Request - hxxp[://]fednowsupport[.]com[/]claim"
	fresh := `Dear Abuse Team,

We represent Publishers Clearing House (awards-pch.com). The site hxxp[://]fednowsupport[.]com is impersonating Publishers Clearing House (awards-pch.com, www.awards-pch.com) to defraud consumers.
Official site: https://awards-pch.com  Rules: https://awards-pch.com/rules  Privacy: https://awards-pch.com/privacy

Regards,
Brand Protection Team
https://awards-pch.com | https://www.awards-pch.com/contact`
	links := []string{"https://awards-pch.com", "https://awards-pch.com/rules", "https://awards-pch.com/privacy", "https://www.awards-pch.com/contact", "https://awards-pch.com/a", "https://awards-pch.com/b"}
	got := FindReported(subject, fresh, fresh, links, []string{"brandprotection@vendor.example"})
	if len(got.Domains) == 0 || got.Domains[0] != "fednowsupport.com" {
		t.Fatalf("takedown: domains = %v", got.Domains)
	}
	if got.AsSent["fednowsupport.com"] != "hxxp[://]fednowsupport[.]com[/]claim" {
		t.Errorf("as sent = %q", got.AsSent["fednowsupport.com"])
	}

	// A police request: the site asked about, not the police's own domain.
	subject = "Police Request - PAD/26/01940430/KRIM"
	fresh = `Sehr geehrte Damen und Herren,

im Zuge von Ermittlungen ersuchen wir um Auskunft zur Domain shop-schnaeppchen24.at (Betrugsverdacht).

Mit freundlichen Grüßen
Landespolizeidirektion Wien
www.polizei.gv.at`
	got = FindReported(subject, fresh, fresh, []string{"https://www.polizei.gv.at"}, []string{"ermittlung@bmi.gv.at"})
	if len(got.Domains) == 0 || got.Domains[0] != "shop-schnaeppchen24.at" {
		t.Fatalf("police: domains = %v", got.Domains)
	}
	// With nothing but their own domain, there's nothing to target.
	only := FindReported("Police Request - PAD/26/1", "Bitte um Rückruf.\n\nMit freundlichen Grüßen\nLPD Wien\nwww.polizei.gv.at", "", nil, nil)
	if len(only.Domains) > 0 && !officialDomain(only.Domains[0]) {
		t.Errorf("police only: %v", only.Domains)
	}
}
