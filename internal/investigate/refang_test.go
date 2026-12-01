package investigate

import "testing"

func TestRefang(t *testing.T) {
	cases := map[string]string{
		"example[.]com":                   "example.com",
		"example(.)com":                   "example.com",
		"example{.}com":                   "example.com",
		"example[dot]com":                 "example.com",
		"example [ . ] co [.] uk":         "example.co.uk",
		"login.evil[.]example[.]net":      "login.evil.example.net",
		"hxxps://evil[.]example/path?a=b": "https://evil.example/path?a=b",
		"hxxp[:]//evil[.]example":         "http://evil.example",
		"hXXps[://]evil[.]example":        "https://evil.example",
		"https[:]//evil(.)example[/]x":    "https://evil.example/x",
		"192[.]0[.]2[.]1":                 "192.0.2.1",
		"phisher[@]bad[.]example":         "phisher@bad.example",
		"phisher[at]bad[dot]example":      "phisher@bad.example",
		"example.com":                     "example.com",
		"https://example.com/a[1]":        "https://example.com/a[1]",
		"  example[.]com  ":               "example.com",
	}
	for in, want := range cases {
		if got := Refang(in); got != want {
			t.Errorf("Refang(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTargetForDefangedAndPasted(t *testing.T) {
	cases := map[string]Target{
		"evil[.]example[.]com":           {"domain", "evil.example.com"},
		"hxxps://login.evil[.]example/x": {"domain", "login.evil.example"},
		"https://example.com:8443/a?b=c": {"domain", "example.com"},
		"phisher[@]bad[.]example":        {"domain", "bad.example"},
		"hxxp://192[.]0[.]2[.]7/payload": {"ip", "192.0.2.7"},
		"EXAMPLE[.]COM.":                 {"domain", "example.com"},
	}
	for in, want := range cases {
		got, err := TargetFor("domain", in)
		if err != nil || got != want {
			t.Errorf("TargetFor(domain, %q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
}
