package pdf

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func TestDocument(t *testing.T) {
	d := New("Watchpost WP-1")
	d.Title("Report (with parentheses) and a backslash \\")
	d.KV("Target", "example.com")
	d.Text(strings.Repeat("A long sentence that must wrap across lines. ", 400))
	d.Mono(strings.Repeat("f", 300))
	d.Text("Unicode: café — “quotes” ✓")
	img := image.NewRGBA(image.Rect(0, 0, 20, 10))
	img.Set(1, 1, color.RGBA{255, 0, 0, 255})
	var buf bytes.Buffer
	png.Encode(&buf, img)
	if !d.Logo(buf.Bytes(), 100, 40) {
		t.Fatal("logo not placed")
	}
	if d.Logo([]byte("not an image"), 100, 40) {
		t.Fatal("garbage logo accepted")
	}
	out := d.Bytes()
	if !bytes.HasPrefix(out, []byte("%PDF-1.4")) || !bytes.HasSuffix(out, []byte("%%EOF\n")) {
		t.Fatal("not a PDF")
	}
	if len(d.pages) < 3 {
		t.Fatalf("expected wrapping onto several pages, got %d", len(d.pages))
	}
	if !bytes.Contains(out, []byte(`\(with parentheses\)`)) {
		t.Fatal("parentheses not escaped")
	}
}

func TestWrapFits(t *testing.T) {
	for _, line := range wrap(strings.Repeat("word ", 100)+strings.Repeat("x", 500), 10, false, false, 300) {
		w := 0.0
		for _, r := range line {
			w += runeWidth(r, false, false) * 10 / 1000
		}
		if w > 300.01 {
			t.Fatalf("line too wide (%.1f): %q", w, line)
		}
	}
}
