package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSafeNextBlocksOffsiteRedirects(t *testing.T) {
	bad := []string{"", "https://evil.example", "//evil.example", "/\t/evil.example", "/\n/evil.example", "/\r/evil.example",
		"/\\evil.example", "/\\/evil.example", "/x\\y", "/auth/login", "evil.example", "/\x00x", "/%2F%2Fevil.example\t"}
	for _, s := range bad {
		if got := safeNext(s); got != "/" {
			t.Errorf("safeNext(%q) = %q, want /", s, got)
		}
	}
	for _, s := range []string{"/cases/WP-1001?tab=notes", "/library?open=3#open", "/"} {
		if got := safeNext(s); got != s {
			t.Errorf("safeNext(%q) = %q", s, got)
		}
	}
}

func TestDevLoginOnlyFromThisMachine(t *testing.T) {
	r := httptest.NewRequest("GET", "/auth/dev", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	if !devLocal(r) {
		t.Fatal("a direct local request should be allowed")
	}
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if devLocal(r) {
		t.Fatal("a proxied request must be refused")
	}
	r = httptest.NewRequest("GET", "/auth/dev", nil)
	r.RemoteAddr = "10.1.2.3:5555"
	if devLocal(r) {
		t.Fatal("a non-loopback request must be refused")
	}
}

// Personal AI settings may only reach public addresses.
func TestPersonalAIBlocksInternalAddresses(t *testing.T) {
	var hit bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	for _, base := range []string{srv.URL, "https://localhost:1/v1", "https://169.254.169.254/latest", "http://example.com/v1"} {
		_, err := complete(context.Background(), AIConfig{Provider: "openai", BaseURL: base, Model: "m", Key: "k", Source: "personal"}, "s", "u", false)
		if err == nil || !(strings.Contains(err.Error(), "public") || strings.Contains(err.Error(), "https")) {
			t.Errorf("%s: err = %v", base, err)
		}
	}
	if hit {
		t.Fatal("a request reached the internal server")
	}
}
