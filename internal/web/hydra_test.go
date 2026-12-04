package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// withIHDR rewrites the image size in a PNG's header (with a valid CRC).
func withIHDR(b []byte, w, h uint32) []byte {
	out := append([]byte{}, b...)
	binary.BigEndian.PutUint32(out[16:], w)
	binary.BigEndian.PutUint32(out[20:], h)
	binary.BigEndian.PutUint32(out[29:], crc32.ChecksumIEEE(out[12:29]))
	return out
}

func TestCheckPNG(t *testing.T) {
	good := testPNG(t, 40, 30)
	if err := checkPNG(good); err != nil {
		t.Fatalf("valid PNG rejected: %v", err)
	}
	bad := map[string][]byte{
		"empty":        nil,
		"not png":      append([]byte("GIF89a"), good[6:]...),
		"truncated":    good[:len(good)-5],
		"trailing":     append(append([]byte{}, good...), 'x'),
		"too wide":     withIHDR(good, 5000, 30),
		"too tall":     withIHDR(good, 40, 25000),
		"zero size":    withIHDR(good, 0, 30),
		"crc mismatch": func() []byte { b := append([]byte{}, good...); b[len(b)-13] ^= 0xff; return b }(),
	}
	for name, b := range bad {
		if err := checkPNG(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHydraTarget(t *testing.T) {
	ok := map[string]string{
		"example.com":                     "example.com",
		"example[.]com":                   "example.com",
		"hxxps://login.example.net/a?b=1": "https://login.example.net/a?b=1",
		"shop.example.org:8443/x":         "shop.example.org:8443/x",
		"8.8.8.8":                         "8.8.8.8",
		"[2606:4700::1]:443":              "[2606:4700::1]:443",
	}
	for in, want := range ok {
		got, err := hydraTarget(in)
		if err != nil || got != want {
			t.Errorf("hydraTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "has space.com", "localhost", "10.0.0.1", "http://192.168.1.1/admin", "ftp://example.com",
		"javascript:alert(1)", "file:///etc/passwd", "[::1]", "example", ".example.com", strings.Repeat("a", 2050) + ".com"} {
		if got, err := hydraTarget(in); err == nil {
			t.Errorf("hydraTarget(%q) accepted as %q", in, got)
		}
	}
}

func TestParseHydraList(t *testing.T) {
	valid := map[string]bool{"de": true, "nl": true, "jp": true}
	lines, problems := parseHydraList("example.com\n\n# a comment\nexample[.]net nl\nhttps://x.example.org/login, jp\nexample.com\nexample.com nl\n", "de", valid)
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	want := []hydraLine{{"example.com", "de"}, {"example.net", "nl"}, {"https://x.example.org/login", "jp"}, {"example.com", "nl"}}
	if len(lines) != len(want) {
		t.Fatalf("got %v", lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d = %v, want %v", i, lines[i], want[i])
		}
	}
	_, problems = parseHydraList("example.com xx\n10.1.2.3\nexample.com nl extra\n", "de", valid)
	if len(problems) != 3 {
		t.Errorf("want 3 problems, got %v", problems)
	}
}

func TestHydraClientID(t *testing.T) {
	if id, ok := hydraIDFromClient(hydraClientID(42)); !ok || id != 42 {
		t.Fatal("round trip failed")
	}
	for _, s := range []string{"", "test-1", "wp-", "wp-x", "wp--3", "wp-0"} {
		if _, ok := hydraIDFromClient(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

// A fake capture server, to check the client's checks.
func TestHydraClient(t *testing.T) {
	img := testPNG(t, 20, 10)
	sum := sha256.Sum256(img)
	good := hex.EncodeToString(sum[:])
	var deleted []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("k", 40) {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorised"}`))
			return
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/captures":
			var body struct{ Items []hydraSubmitItem }
			json.NewDecoder(r.Body).Decode(&body)
			out := []map[string]string{}
			for i, it := range body.Items {
				out = append(out, map[string]string{"id": strings.Repeat("a", 31) + string(rune('0'+i)), "client_id": it.ClientID, "status": "queued"})
			}
			json.NewEncoder(w).Encode(map[string]any{"captures": out})
		case r.URL.Path == "/v1/captures/good/image":
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("X-Hydra-SHA256", good)
			w.Write(img)
		case r.URL.Path == "/v1/captures/tampered/image":
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("X-Hydra-SHA256", good)
			w.Write(append(append([]byte{}, img...), 0))
		case r.URL.Path == "/v1/captures/html/image":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<script>alert(1)</script>"))
		case r.Method == "DELETE":
			deleted = append(deleted, r.URL.Path)
			if strings.HasSuffix(r.URL.Path, "/gone") {
				w.WriteHeader(404)
				w.Write([]byte(`{"error":"no such capture"}`))
				return
			}
			w.Write([]byte(`{"deleted":true}`))
		case r.URL.Path == "/v1/redirect":
			http.Redirect(w, r, "https://169.254.169.254/", http.StatusFound)
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer srv.Close()
	c := &hydraClient{base: srv.URL, key: strings.Repeat("k", 40), http: srv.Client()}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := context.Background()

	sent, err := c.submit(ctx, []hydraSubmitItem{{Target: "example.com", Country: "nl", Device: "desktop", ClientID: "wp-1"}})
	if err != nil || len(sent) != 1 || sent[0].ClientID != "wp-1" {
		t.Fatalf("submit: %v %v", sent, err)
	}
	if data, got, err := c.image(ctx, "good", good); err != nil || got != good || !bytes.Equal(data, img) {
		t.Fatalf("good image: %v", err)
	}
	if _, _, err := c.image(ctx, "good", strings.Repeat("0", 64)); err == nil {
		t.Error("image whose hash differs from the record was accepted")
	}
	if _, _, err := c.image(ctx, "tampered", ""); err == nil {
		t.Error("tampered image was accepted")
	}
	if _, _, err := c.image(ctx, "html", ""); err == nil {
		t.Error("non-PNG content was accepted")
	}
	if err := c.delete(ctx, "gone"); err != nil {
		t.Errorf("deleting an already-deleted capture should succeed: %v", err)
	}
	if _, _, err := c.do(ctx, "GET", "/v1/redirect", nil, 1024); err == nil {
		t.Error("redirect was followed or treated as success")
	}
	bad := &hydraClient{base: srv.URL, key: "wrong", http: srv.Client()}
	if _, err := bad.health(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("bad key: %v", err)
	}
}
