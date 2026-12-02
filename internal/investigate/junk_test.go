package investigate

import (
	"strings"
	"testing"
)

func mk(headers, body string) []byte {
	return []byte(strings.ReplaceAll(headers+"\n\n"+body, "\n", "\r\n"))
}

func TestCheckJunk(t *testing.T) {
	cases := []struct {
		name, headers, text string
		strict, junk        bool
	}{
		{"phishing report", "From: jane@victim.example\nSubject: Phishing site impersonating Corp", "The site hxxps://evil[.]example is phishing our customers. Please take it down.", true, false},
		{"report flagged as spam", "From: jane@victim.example\nSubject: Phishing on your network\nX-Spam-Flag: YES", "Phishing page hosted on your server at evil.example", true, false},
		{"plain spam", "From: deals@shop.example\nSubject: You won!\nX-Spam-Status: Yes, score=9", "Claim your prize now", false, true},
		{"microsoft scl", "From: x@y.example\nSubject: hello\nX-MS-Exchange-Organization-SCL: 6", "hi there", false, true},
		{"out of office", "From: bob@registrar.example\nSubject: Automatic reply: Abuse report for evil.example\nAuto-Submitted: auto-replied", "I am out of the office.", true, true},
		{"ooo subject only", "From: bob@registrar.example\nSubject: Out of Office: Abuse report", "Back Monday.", true, true},
		{"newsletter", "From: news@vendor.example\nSubject: November threat roundup\nList-Unsubscribe: <mailto:u@vendor.example>", "Ransomware attacks rose 20% this month. Read our report.", true, true},
		{"list mail with real report", "From: reports@feed.example\nSubject: Abuse report: phishing site on your network\nList-Unsubscribe: <mailto:u@feed.example>", "Phishing page hosted on your network: hxxp://bad[.]example", true, false},
		{"sales pitch", "From: sam@seo.example\nSubject: Quick question about your website", "We offer SEO services and link building to increase your traffic.", false, true},
		{"vague personal mail strict", "From: kim@x.example\nSubject: Hello", "Are you free for lunch tomorrow?", true, true},
		{"vague personal mail standard", "From: kim@x.example\nSubject: Hello", "Are you free for lunch tomorrow?", false, false},
		{"legal request", "From: officer@police.example\nSubject: Preservation request", "Please preserve records for the domain evil.example under the attached court order.", true, false},
		{"compliance request", "From: dpo@corp.example\nSubject: Data subject request", "Under GDPR I request a copy of my data.", true, false},
		{"terse removal request", "From: lee@y.example\nSubject: Fake bank login", "Please remove https://secure.login.evil-bank.co.uk/auth now.", true, false},
		{"defanged only", "From: max@z.example\nSubject: kit", "hxxps://brand-verify.github[.]io/login", true, false},
		{"bulk-service marketing", "From: m@brand.example\nSubject: Our new plans\nX-Mailgun-Tag: promo", "Check out our pricing plans", true, true},
	}
	for _, c := range cases {
		got := CheckJunk(mk(c.headers, c.text), c.text, c.strict)
		if got.Junk != c.junk {
			t.Errorf("%s: junk=%v (%s), want %v", c.name, got.Junk, got.Reason, c.junk)
		}
	}
	arf := mk("From: fbl@isp.example\nSubject: Abuse\nContent-Type: multipart/report; report-type=feedback-report; boundary=\"B\"", "--B\nContent-Type: text/plain\n\nThis is an abuse report.\n--B--")
	if got := CheckJunk(arf, "", true); got.Junk || !got.Report {
		t.Errorf("ARF: %+v", got)
	}
}
