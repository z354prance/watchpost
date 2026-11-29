package web

import (
	"strings"
	"testing"
)

func TestNormIndicator(t *testing.T) {
	ok := map[[2]string]string{
		{"domain", "Login.Example.COM."}:                     "login.example.com",
		{"ip", "93.184.216.34"}:                              "93.184.216.34",
		{"ip", "::ffff:8.8.4.4"}:                             "8.8.4.4",
		{"email", "Pay Pal <Security@Paypa1-Login.example>"}: "security@paypa1-login.example",
		{"url", "https://EVIL.example/x?a=1#frag"}:           "https://evil.example/x?a=1",
		{"sha256", strings.Repeat("AB", 32)}:                 strings.Repeat("ab", 32),
	}
	for in, want := range ok {
		if got, good := normIndicator(in[0], in[1]); !good || got != want {
			t.Errorf("%v: got %q %v, want %q", in, got, good, want)
		}
	}
	for _, bad := range [][2]string{{"ip", "10.0.0.1"}, {"ip", "127.0.0.1"}, {"domain", "localhost"}, {"domain", "1.2.3.4"},
		{"url", "javascript:alert(1)"}, {"email", "not-an-address"}, {"sha256", "abc"}} {
		if v, good := normIndicator(bad[0], bad[1]); good {
			t.Errorf("%v accepted as %q", bad, v)
		}
	}
}

func TestEmailAnalysisIndicators(t *testing.T) {
	s := newIndicatorSet()
	s.addEmailAnalysis([]byte(`{"from":"Bank <alerts@bank-secure.example>","reply_to":"collect@mailbox.example","public_ips":["151.101.1.69","192.168.1.5"],
		"links":[{"url":"https://bank-secure.example/login","host":"bank-secure.example"}],
		"attachments":[{"name":"invoice.html","sha256":"`+strings.Repeat("c", 64)+`"}]}`), "Email evidence")
	got := map[string]string{}
	for _, in := range s.list() {
		got[in.Kind+" "+in.Value] = strings.Join(in.Sources, ",")
	}
	for _, want := range []string{"email alerts@bank-secure.example", "email collect@mailbox.example", "domain bank-secure.example",
		"domain mailbox.example", "ip 151.101.1.69", "url https://bank-secure.example/login", "sha256 " + strings.Repeat("c", 64)} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s (have %v)", want, got)
		}
	}
	if _, ok := got["ip 192.168.1.5"]; ok {
		t.Error("private IP kept")
	}
	if got["sha256 "+strings.Repeat("c", 64)] != "Email evidence attachment" {
		t.Errorf("attachment source = %q", got["sha256 "+strings.Repeat("c", 64)])
	}
}

func TestProviderNames(t *testing.T) {
	if n := registrarName([]byte(`{"entities":["registrant: Privacy Service","registrar: NameCheap, Inc. <abuse@namecheap.com>"]}`)); n != "NameCheap, Inc." {
		t.Errorf("registrar = %q", n)
	}
	if n := registrarName([]byte(`{"entities":["abuse/registrar: Example Registrar"]}`)); n != "Example Registrar" {
		t.Errorf("registrar with roles = %q", n)
	}
	if n := networkName([]byte(`{"mappings":[{"asn":"13335","as_name":"CLOUDFLARENET, US"}]}`)); n != "CLOUDFLARENET" {
		t.Errorf("network = %q", n)
	}
	if n := networkName([]byte(`{"mappings":[{"asn":"64500"}]}`)); n != "AS64500" {
		t.Errorf("network asn = %q", n)
	}
}

func TestCSVSafe(t *testing.T) {
	if csvSafe("=HYPERLINK(1)") != "'=HYPERLINK(1)" || csvSafe("example.com") != "example.com" || csvSafe("-1") != "'-1" {
		t.Fatal("csvSafe")
	}
}
