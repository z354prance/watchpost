package investigate

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestTargetFor(t *testing.T) {
	cases := []struct{ kind, in, wantKind, want string }{
		{"domain", "Example.COM.", "domain", "example.com"},
		{"email", "bad@Phish.example", "domain", "phish.example"},
		{"url", "https://user@login.example.net:8443/x?y", "domain", "login.example.net"},
		{"url", "login.example.org/path", "domain", "login.example.org"},
		{"ip", "2001:4860:4860::8888", "ip", "2001:4860:4860::8888"},
		{"url", "http://203.0.113.9/", "ip", "203.0.113.9"},
	}
	for _, c := range cases {
		got, err := TargetFor(c.kind, c.in)
		if err != nil || got.Kind != c.wantKind || got.Value != c.want {
			t.Errorf("TargetFor(%s,%q) = %+v, %v", c.kind, c.in, got, err)
		}
	}
	for _, bad := range [][2]string{{"complaint", "x"}, {"ip", "not-ip"}, {"domain", "nodots"}, {"domain", "bad_-.com/x"}} {
		if _, err := TargetFor(bad[0], bad[1]); err == nil {
			t.Errorf("TargetFor(%v) accepted", bad)
		}
	}
}

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "10.1.2.3": false, "127.0.0.1": false, "100.64.1.1": false,
		"192.0.2.5": false, "169.254.1.1": false, "2001:db8::1": false, "2606:4700::1111": true, "::ffff:10.0.0.1": false} {
		if got := IsPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublic(%s) = %v", s, got)
		}
	}
}

func TestReverseName(t *testing.T) {
	if got := reverseName(netip.MustParseAddr("192.0.2.10")); got != "10.2.0.192" {
		t.Fatal(got)
	}
	if got := reverseName(netip.MustParseAddr("2001:db8::1")); !strings.HasPrefix(got, "1.0.0.0") || !strings.HasSuffix(got, "8.b.d.0.1.0.0.2") {
		t.Fatal(got)
	}
}

func TestParseOrigin(t *testing.T) {
	o, ok := parseOrigin("15169 | 8.8.8.0/24 | US | arin | 2023-12-28")
	if !ok || o.ASN != "15169" || o.Prefix != "8.8.8.0/24" || o.Country != "US" {
		t.Fatalf("%+v %v", o, ok)
	}
	if _, ok := parseOrigin("garbage"); ok {
		t.Fatal("parsed garbage")
	}
	if _, ok := parseOrigin("AS1 | not-a-prefix | US | arin | x"); ok {
		t.Fatal("parsed bad prefix")
	}
}

func TestInspectURL(t *testing.T) {
	r, err := InspectURL("https://www.bank.com@xn--bnk-sna.example:8443/login?next=https://evil.example/")
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "xn--bnk-sna.example" || r.Unicode != "bönk.example" {
		t.Fatalf("host %q unicode %q", r.Host, r.Unicode)
	}
	joined := strings.Join(r.Warnings, "\n")
	for _, want := range []string{"before '@'", "Internationalized", "Non-standard port", "possible redirect"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing warning %q in %s", want, joined)
		}
	}
	if !strings.Contains(r.Defanged, "hxxps") || strings.Contains(r.Defanged, "://") && !strings.Contains(r.Defanged, "[://]") {
		t.Errorf("defang %q", r.Defanged)
	}
	if r2, _ := InspectURL("https://a.example/‮x"); !strings.Contains(strings.Join(r2.Warnings, " "), "invisible") {
		t.Error("bidi control not flagged")
	}
	if _, err := InspectURL(strings.Repeat("a", 9000)); err == nil {
		t.Error("oversized URL accepted")
	}
}

func TestPunycode(t *testing.T) {
	for in, want := range map[string]string{"mnchen-3ya": "münchen", "bcher-kva": "bücher", "fsq": "例"} {
		if got, err := punyDecode(in); err != nil || got != want {
			t.Errorf("punyDecode(%s) = %q, %v", in, got, err)
		}
	}
	if _, err := punyDecode("!!"); err == nil {
		t.Error("bad input accepted")
	}
}

func TestAnalyzeEmail(t *testing.T) {
	raw, err := os.ReadFile("testdata/phish.eml")
	if err != nil {
		t.Fatal(err)
	}
	a := AnalyzeEmail(raw)
	if a.Subject != "Action required: verify your account" {
		t.Errorf("subject %q", a.Subject)
	}
	if strings.Join(a.Auth, ",") != "spf=fail,dkim=none,dmarc=fail" {
		t.Errorf("auth %v", a.Auth)
	}
	if strings.Join(a.IPs, ",") != "8.8.4.4" {
		t.Errorf("ips %v (documentation ranges must be excluded)", a.IPs)
	}
	if len(a.Links) != 1 || !a.Links[0].Mismatch || a.Links[0].Host != "corporatetools-support.com.login-verify.example" {
		t.Errorf("links %+v", a.Links)
	}
	if len(a.Attachments) != 1 || a.Attachments[0].Name != "invoice.pdf" || len(a.Attachments[0].SHA256) != 64 {
		t.Errorf("attachments %+v", a.Attachments)
	}
	if len(a.Hops) != 2 || a.Hops[0].By != "mx.corporatetools.com" {
		t.Errorf("hops %+v", a.Hops)
	}
	if !strings.Contains(strings.Join(a.Warnings, " "), "Reply-To") {
		t.Errorf("warnings %v", a.Warnings)
	}
}

func TestAnalyzeEmailHostile(t *testing.T) {
	// Deep nesting and garbage must not panic or loop.
	var b strings.Builder
	b.WriteString("Subject: x\r\nContent-Type: multipart/mixed; boundary=a0\r\n\r\n")
	for i := 0; i < 20; i++ {
		b.WriteString("--a" + string(rune('0'+i%10)) + "\r\nContent-Type: multipart/mixed; boundary=a" + string(rune('0'+(i+1)%10)) + "\r\n\r\n")
	}
	a := AnalyzeEmail([]byte(b.String()))
	_ = a
	AnalyzeEmail([]byte("not an email at all"))
	AnalyzeEmail(nil)
}

func TestEmailBodyThreadingAndAttachment(t *testing.T) {
	raw, _ := os.ReadFile("testdata/reply.eml")
	a := AnalyzeEmail(raw)
	if !strings.HasPrefix(a.BodyText, "Hi Jerry,") || !strings.Contains(a.BodyText, "\n") {
		t.Fatalf("body %q", a.BodyText)
	}
	if a.InReplyTo != "<sent1.wp1001@corporatetools.com>" || len(a.References) != 1 || a.Cc != "legal@registrar.example" || a.SentAt == nil {
		t.Fatalf("threading headers %+v", a)
	}
	att, data, ok := ExtractAttachment(raw, 0)
	if !ok || att.Name != "ticket-RA-55120.txt" || !strings.HasPrefix(string(data), "Ticket RA-55120") {
		t.Fatalf("attachment %+v %q %v", att, data, ok)
	}
	if _, _, ok := ExtractAttachment(raw, 5); ok {
		t.Fatal("out-of-range attachment returned")
	}
	html, _ := os.ReadFile("testdata/html.eml")
	h := AnalyzeEmail(html)
	if strings.Contains(h.BodyText, "<") || strings.Contains(h.BodyText, "color:red") || !strings.Contains(h.BodyText, "has been removed") {
		t.Fatalf("html body %q", h.BodyText)
	}
}
