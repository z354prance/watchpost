package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/z354prance/watchpost/internal/pdf"
)

func withFakeICANN(t *testing.T, h http.HandlerFunc) string {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	oldClient := officialClient
	officialClient = srv.Client()
	officialHosts["127.0.0.1"], officialAnyPort = true, true
	t.Cleanup(func() { officialClient = oldClient; delete(officialHosts, "127.0.0.1"); officialAnyPort = false })
	return srv.URL
}

func TestFetchOfficialHTML(t *testing.T) {
	page := `<html><body><nav>Menu Login Search</nav><main><h1>Registrar Accreditation Agreement</h1><p>` +
		strings.Repeat("Registrar shall take reasonable and prompt steps to investigate reports of abuse. ", 10) +
		`</p><h2>3.18 Registrar's Abuse Contact and Duty to Investigate Reports of Abuse.</h2></main><footer>Cookie notice</footer></body></html>`
	base := withFakeICANN(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(page)) })
	d, err := fetchOfficial(context.Background(), OfficialSource{URL: base + "/raa", Marker: "3.18"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Text, "3.18 Registrar's Abuse Contact") || strings.Contains(d.Text, "Menu Login") || strings.Contains(d.Text, "Cookie notice") {
		t.Fatalf("text = %q", d.Text)
	}
	if d.Type != "text/html" || len(d.SHA) != 64 {
		t.Fatalf("type %q sha %q", d.Type, d.SHA)
	}
}

func TestFetchOfficialPDF(t *testing.T) {
	p := pdf.New("URS")
	p.Heading("Uniform Rapid Suspension Procedure")
	p.Text(strings.Repeat("The Complaint shall be submitted to a URS Provider and the complainant must show clear and convincing evidence. ", 6))
	base := withFakeICANN(t, func(w http.ResponseWriter, r *http.Request) { w.Write(p.Bytes()) })
	d, err := fetchOfficial(context.Background(), OfficialSource{URL: base + "/urs.pdf", Marker: "complaint"})
	if err != nil {
		t.Fatal(err)
	}
	if !d.TextFromPDF || !strings.Contains(d.Text, "clear and convincing evidence") {
		t.Fatalf("pdf text = %q", d.Text)
	}
}

func TestFetchOfficialRefusesOtherHosts(t *testing.T) {
	base := withFakeICANN(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/doc", http.StatusFound)
	})
	if _, err := fetchOfficial(context.Background(), OfficialSource{URL: base + "/x"}); err == nil || !strings.Contains(err.Error(), "redirected away") {
		t.Fatalf("redirect off ICANN not refused: %v", err)
	}
	if _, err := fetchOfficial(context.Background(), OfficialSource{URL: "https://evil.example/doc"}); err == nil {
		t.Fatal("non-ICANN host accepted")
	}
	for _, s := range officialSources {
		u, _ := url.Parse(s.URL)
		if !officialURLAllowed(u) {
			t.Errorf("built-in source not allowed: %s", s.URL)
		}
	}
}

func TestFetchOfficialWrongDocument(t *testing.T) {
	base := withFakeICANN(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<main><h1>Page moved</h1><p>" + strings.Repeat("This page is no longer here. ", 20) + "</p></main>"))
	})
	if _, err := fetchOfficial(context.Background(), OfficialSource{URL: base + "/x", Marker: "3.18"}); err == nil {
		t.Fatal("a page without the expected text was accepted")
	}
}

func TestLineDiff(t *testing.T) {
	d := lineDiff("a\nb\nc\nd", "a\nB\nc\nd\ne")
	var got []string
	for _, l := range d {
		got = append(got, l.Op+l.Text)
	}
	if strings.Join(got, "|") != "a|-b|+B|c|d|+e" {
		t.Fatalf("diff = %v", got)
	}
	c := compactDiff(lineDiff(strings.Repeat("same\n", 20)+"old", strings.Repeat("same\n", 20)+"new"))
	if c[0].Op != "…" || len(c) > 6 {
		t.Fatalf("compact = %v", c)
	}
}
