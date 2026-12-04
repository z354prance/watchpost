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

// Cases from the watched abuse inbox that picked the wrong target.
func TestFindReportedDisguisedAndFooters(t *testing.T) {
	// A Japanese phishing email: the link shows the real brand's address but
	// goes elsewhere, and the footer names the brand's site.
	raw := "From: \"American Express\" <info@notice-amex.example>\r\n" +
		"To: abuse@registry.example\r\nSubject: =?UTF-8?B?44CQQW1lcmljYW5fRXhwcmVzc+OAkeOBlOiri+axgumHkemhjeeiuuWumuOBruOBlOahiOWGhQ==?=\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		`<html><body><p>いつもアメリカン・エキスプレスをご利用いただきありがとうございます。</p>` +
		`<p>ご請求金額が確定しました。下記よりご確認ください。</p>` +
		`<p><a href="https://amex-jp-secure-login.xyz/session/verify">https://www.americanexpress.co.jp/myca/logon</a></p>` +
		`<table><tr><td>americanexpress.co.jp</td><td>optimized</td></tr></table>` +
		`<p>Copyright © 2026 American Express International, Inc. All rights reserved. www.americanexpress.co.jp</p></body></html>`
	an := AnalyzeEmail([]byte(raw))
	disguised := false
	for _, l := range an.Links {
		disguised = disguised || l.Mismatch
	}
	if !disguised {
		t.Fatalf("the disguised link wasn't noticed: %+v", an.Links)
	}
	if strings.Contains(an.BodyText, "co.jpoptimized") {
		t.Errorf("table cells ran together: %q", an.BodyText)
	}
	got := FindReportedLinks(an.Subject, an.BodyText, an.BodyText, an.Links, []string{"info@notice-amex.example", "abuse@registry.example"})
	if len(got.Domains) == 0 || got.Domains[0] != "amex-jp-secure-login.xyz" {
		t.Fatalf("domains = %v", got.Domains)
	}
	if !got.Disguised {
		t.Error("Disguised should be set")
	}
	for _, c := range AbuseCategories(an.Subject + "\n" + an.BodyText) {
		if c == "copyright" {
			t.Error("a copyright footer made it a copyright case")
		}
	}

	// No disguise, just a "click here" link and the brand in the footer.
	plain := "いつもご利用ありがとうございます。\nポイントの有効期限が近づいています。\n\n© 2026 American Express. americanexpress.com"
	got = FindReportedLinks("【American_Express】ポイント有効期限のお知らせ", plain, plain,
		[]EmailLink{{URL: "https://points-amex.example/claim", Host: "points-amex.example", Text: "こちら"}}, nil)
	if len(got.Domains) == 0 || got.Domains[0] != "points-amex.example" {
		t.Errorf("footer brand outranked the link: %v", got.Domains)
	}

	// Words glued together by HTML never become a domain.
	glued := FindReported("DECISION - Roblox Corporation v. valdar stewart, FA2610002254110",
		"Visit adrforum.comoptimized for the decision on roblox-giftcards.com", "", nil, []string{"udrp@adrforum.com"})
	for _, d := range glued.Domains {
		if d == "adrforum.comoptimized" {
			t.Errorf("glued text accepted as a domain: %v", glued.Domains)
		}
	}
	if len(glued.Domains) == 0 || glued.Domains[0] != "roblox-giftcards.com" {
		t.Errorf("glued: domains = %v", glued.Domains)
	}

	if c := AbuseCategories("Copyright © 2026 Example Inc. All rights reserved."); len(c) != 0 {
		t.Errorf("footer alone gave categories %v", c)
	}
	if c := AbuseCategories("DMCA notice: this page infringes our copyright."); len(c) == 0 {
		t.Error("a real copyright complaint lost its category")
	}
}

func TestKnownTLD(t *testing.T) {
	for _, h := range []string{"example.com", "daga88.mobile", "shop.co.uk", "x.xn--p1ai", "evil.example"} {
		if !KnownTLD(h) {
			t.Errorf("%s rejected", h)
		}
	}
	for _, h := range []string{"adrforum.comoptimized", "report.pdfx", "nothing", "a.github"} {
		if KnownTLD(h) {
			t.Errorf("%s accepted", h)
		}
	}
}
