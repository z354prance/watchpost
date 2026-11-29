package pdftext

import (
	"strings"
	"testing"

	"github.com/z354prance/watchpost/internal/pdf"
)

func TestExtractOwnPDF(t *testing.T) {
	d := pdf.New("Test")
	d.Heading("Uniform Rapid Suspension")
	body := strings.Repeat("The complainant must show the registrant has no legitimate right (a) or interest in the domain name. ", 8)
	d.Text(body)
	text, err := Extract(d.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "Uniform Rapid Suspension") || !strings.Contains(text, "legitimate right (a) or interest") {
		t.Fatalf("text = %q", text)
	}
	if !Readable(text) {
		t.Fatalf("expected readable text: %q", text[:200])
	}
}

func TestReadableRejectsGlyphCodes(t *testing.T) {
	if Readable(strings.Repeat("\x01\x02ÿþ", 300)) || Readable("short") {
		t.Fatal("non-text accepted")
	}
}

func TestLiteralEscapes(t *testing.T) {
	got, _ := readLiteral([]byte(`(a\(b\) c\\d \101)`))
	if got != `a(b) c\d A` {
		t.Fatalf("got %q", got)
	}
}
