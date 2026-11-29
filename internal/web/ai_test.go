package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Each provider must hit its own endpoint with its own auth header, and the
// reply text must be pulled out of that provider's response shape.
func TestCompleteProviders(t *testing.T) {
	cases := []struct {
		provider, path, header, reply string
	}{
		{"openai", "/chat/completions", "Authorization", `{"choices":[{"message":{"content":"{\"ok\":1}"}}]}`},
		{"azure", "/chat/completions", "api-key", `{"choices":[{"message":{"content":"{\"ok\":1}"}}]}`},
		{"anthropic", "/v1/messages", "x-api-key", `{"content":[{"type":"text","text":"{\"ok\":1}"}]}`},
		{"gemini", "/v1beta/models/m-1:generateContent", "x-goog-api-key", `{"candidates":[{"content":{"parts":[{"text":"{\"ok\":1}"}]}}]}`},
	}
	for _, c := range cases {
		t.Run(c.provider, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					t.Errorf("path %q, want %q", r.URL.Path, c.path)
				}
				if got := r.Header.Get(c.header); !strings.Contains(got, "secret-key") {
					t.Errorf("header %s = %q", c.header, got)
				}
				if c.provider == "azure" && r.URL.Query().Get("api-version") == "" {
					t.Error("azure request has no api-version")
				}
				var body map[string]any
				raw, _ := io.ReadAll(r.Body)
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Fatalf("request body not JSON: %v", err)
				}
				if !strings.Contains(string(raw), "SYSTEM-TEXT") || !strings.Contains(string(raw), "USER-TEXT") {
					t.Error("prompt missing from request")
				}
				w.Write([]byte(c.reply))
			}))
			defer srv.Close()
			old := aiClient
			aiClient = srv.Client()
			defer func() { aiClient = old }()
			text, err := complete(context.Background(), AIConfig{Provider: c.provider, BaseURL: srv.URL, Model: "m-1", Key: "secret-key"}, "SYSTEM-TEXT", "USER-TEXT", true)
			if err != nil {
				t.Fatal(err)
			}
			if text != `{"ok":1}` {
				t.Fatalf("text = %q", text)
			}
		})
	}
}

// Provider error bodies may echo the prompt, so they must not reach the user.
func TestCompleteHidesErrorBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "echo: CONFIDENTIAL CASE TEXT", http.StatusBadRequest)
	}))
	defer srv.Close()
	old := aiClient
	aiClient = srv.Client()
	defer func() { aiClient = old }()
	_, err := complete(context.Background(), AIConfig{Provider: "openai", BaseURL: srv.URL, Model: "m", Key: "k"}, "s", "u", false)
	if err == nil || strings.Contains(err.Error(), "CONFIDENTIAL") {
		t.Fatalf("err = %v", err)
	}
}

func TestSealOpen(t *testing.T) {
	t.Setenv("AI_ENCRYPTION_KEY", "short")
	a := &App{}
	if _, err := a.seal("x"); err == nil {
		t.Fatal("a short encryption key must be refused")
	}
	t.Setenv("AI_ENCRYPTION_KEY", strings.Repeat("k", 40))
	sealed, err := a.seal("sk-live-123")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "sk-live") {
		t.Fatal("key stored in plain text")
	}
	plain, err := a.open(sealed)
	if err != nil || plain != "sk-live-123" {
		t.Fatalf("open = %q, %v", plain, err)
	}
	t.Setenv("AI_ENCRYPTION_KEY", strings.Repeat("z", 40))
	if _, err := a.open(sealed); err == nil {
		t.Fatal("a different encryption key must not open the sealed key")
	}
}
