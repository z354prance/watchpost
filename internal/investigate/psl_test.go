package investigate

import "testing"

func TestPublicSuffixDomains(t *testing.T) {
	for _, c := range []struct{ host, reg, site string }{
		{"login.evil.example.com", "example.com", "example.com"},
		{"evil.com", "evil.com", "evil.com"},
		{"a.b.evil.co.uk", "evil.co.uk", "evil.co.uk"},
		{"shop.evil.com.au", "evil.com.au", "evil.com.au"},
		{"www.evil.com.ar", "evil.com.ar", "evil.com.ar"},
		{"x.evil.github.io", "github.io", "evil.github.io"},
		{"evil.blogspot.com", "blogspot.com", "evil.blogspot.com"},
		{"phish.web.app", "web.app", "phish.web.app"},
		{"bad.s3.amazonaws.com", "amazonaws.com", "bad.s3.amazonaws.com"},
		{"login.secure-brand.xyz", "secure-brand.xyz", "secure-brand.xyz"},
		{"evil.unknowntld", "evil.unknowntld", "evil.unknowntld"},
		{"city.kawasaki.jp", "city.kawasaki.jp", "city.kawasaki.jp"}, // exception rule
		{"a.b.kawasaki.jp", "a.b.kawasaki.jp", "a.b.kawasaki.jp"},    // *.kawasaki.jp
		{"com", "com", "com"},
	} {
		if got := RegisteredDomain(c.host); got != c.reg {
			t.Errorf("RegisteredDomain(%s) = %s, want %s", c.host, got, c.reg)
		}
		if got := SiteDomain(c.host); got != c.site {
			t.Errorf("SiteDomain(%s) = %s, want %s", c.host, got, c.site)
		}
	}
	if !OnPlatform("evil.github.io") || OnPlatform("evil.example.com") {
		t.Error("OnPlatform")
	}
}
