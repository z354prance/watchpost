// Package pdf is a small dependency-free PDF writer for Watchpost reports and
// letters: Helvetica text with word wrapping, headings, page footers and an
// optional PNG or JPEG logo.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"image"
	"image/draw"
	_ "image/jpeg"
	_ "image/png"
	"strings"
	"unicode/utf8"
)

const (
	pageW, pageH = 612.0, 792.0
	margin       = 56.0
	bottom       = 60.0
)

type Doc struct {
	footer string
	pages  [][]string
	y      float64
	images []img
}

type img struct {
	data   []byte
	filter string
	w, h   int
	colors string
	bits   int
}

func New(footer string) *Doc {
	d := &Doc{footer: footer}
	d.newPage()
	return d
}

func (d *Doc) newPage() {
	d.pages = append(d.pages, nil)
	d.y = pageH - margin
}

func (d *Doc) op(s string) { d.pages[len(d.pages)-1] = append(d.pages[len(d.pages)-1], s) }

func (d *Doc) ensure(h float64) {
	if d.y-h < bottom {
		d.newPage()
	}
}

// Space adds vertical space.
func (d *Doc) Space(h float64) {
	d.y -= h
	if d.y < bottom {
		d.newPage()
	}
}

// Rule draws a thin horizontal line.
func (d *Doc) Rule() {
	d.ensure(10)
	d.y -= 4
	d.op(fmt.Sprintf("0.85 0.86 0.9 RG 0.6 w %.1f %.1f m %.1f %.1f l S 0 0 0 RG", margin, d.y, pageW-margin, d.y))
	d.y -= 8
}

type Style struct {
	Size  float64
	Bold  bool
	Gray  bool
	Mono  bool
	Color [3]float64
}

func (d *Doc) Title(s string) { d.write(s, Style{Size: 18, Bold: true}, 0); d.Space(4) }
func (d *Doc) Heading(s string) {
	d.Space(8)
	d.ensure(40)
	d.write(s, Style{Size: 12, Bold: true, Color: [3]float64{0.04, 0.29, 0.53}}, 0)
	d.Space(2)
}
func (d *Doc) Text(s string)                               { d.write(s, Style{Size: 10}, 0) }
func (d *Doc) Bold(s string)                               { d.write(s, Style{Size: 10, Bold: true}, 0) }
func (d *Doc) Small(s string)                              { d.write(s, Style{Size: 8.5, Gray: true}, 0) }
func (d *Doc) Mono(s string)                               { d.write(s, Style{Size: 8.5, Mono: true}, 0) }
func (d *Doc) Indented(s string, st Style, indent float64) { d.write(s, st, indent) }

// KV writes "label: value" with a bold label.
func (d *Doc) KV(label, value string) {
	if strings.TrimSpace(value) == "" {
		value = "—"
	}
	labelW := textWidth(label+": ", 10, true) + 4
	lines := wrap(value, 10, false, false, pageW-2*margin-labelW)
	for i, line := range lines {
		d.ensure(14)
		d.y -= 13
		if i == 0 {
			d.op(fmt.Sprintf("BT 0.42 0.45 0.5 rg /F2 10 Tf %.1f %.1f Td (%s) Tj ET", margin, d.y, esc(label+":")))
		}
		d.op(fmt.Sprintf("BT 0.07 0.09 0.15 rg /F1 10 Tf %.1f %.1f Td (%s) Tj ET", margin+labelW, d.y, esc(line)))
	}
}

func (d *Doc) write(s string, st Style, indent float64) {
	if st.Size == 0 {
		st.Size = 10
	}
	font := "F1"
	switch {
	case st.Mono:
		font = "F3"
	case st.Bold:
		font = "F2"
	}
	lead := st.Size * 1.32
	color := "0.07 0.09 0.15 rg "
	if st.Gray {
		color = "0.42 0.45 0.5 rg "
	} else if st.Color != [3]float64{} {
		color = fmt.Sprintf("%.2f %.2f %.2f rg ", st.Color[0], st.Color[1], st.Color[2])
	}
	for _, para := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		lines := wrap(para, st.Size, st.Bold, st.Mono, pageW-2*margin-indent)
		for _, line := range lines {
			d.ensure(lead)
			d.y -= lead
			if line == "" {
				continue
			}
			d.op(fmt.Sprintf("BT %s/%s %.1f Tf %.1f %.1f Td (%s) Tj ET", color, font, st.Size, margin+indent, d.y, esc(line)))
		}
	}
}

// Logo places an image at the top-left of the current position, scaled to
// maxH points tall (and at most maxW wide). Unsupported images are skipped.
func (d *Doc) Logo(data []byte, maxW, maxH float64) bool {
	im, ok := decodeImage(data)
	if !ok {
		return false
	}
	w, h := float64(im.w), float64(im.h)
	scale := maxH / h
	if w*scale > maxW {
		scale = maxW / w
	}
	w, h = w*scale, h*scale
	d.ensure(h + 6)
	d.images = append(d.images, im)
	d.y -= h
	d.op(fmt.Sprintf("q %.2f 0 0 %.2f %.1f %.1f cm /Im%d Do Q", w, h, margin, d.y, len(d.images)))
	d.y -= 6
	return true
}

func decodeImage(data []byte) (img, bool) {
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return img{}, false
	}
	b := src.Bounds()
	rgba := image.NewRGBA(b)
	// Flatten transparency onto white.
	draw.Draw(rgba, b, image.White, image.Point{}, draw.Src)
	draw.Draw(rgba, b, src, b.Min, draw.Over)
	raw := make([]byte, 0, b.Dx()*b.Dy()*3)
	for i := 0; i < len(rgba.Pix); i += 4 {
		raw = append(raw, rgba.Pix[i], rgba.Pix[i+1], rgba.Pix[i+2])
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(raw)
	zw.Close()
	return img{data: z.Bytes(), filter: "/FlateDecode", w: b.Dx(), h: b.Dy(), colors: "/DeviceRGB", bits: 8}, true
}

// Bytes renders the document.
func (d *Doc) Bytes() []byte {
	var objs []string
	add := func(s string) int { objs = append(objs, s); return len(objs) }
	add("<< /Type /Catalog /Pages 2 0 R >>")
	add("") // pages, filled below
	f1 := add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	f2 := add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	f3 := add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
	var xobjects []string
	var streams = map[int][]byte{}
	for i, im := range d.images {
		id := add(fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent %d /Filter %s /Length %d >>",
			im.w, im.h, im.colors, im.bits, im.filter, len(im.data)))
		streams[id] = im.data
		xobjects = append(xobjects, fmt.Sprintf("/Im%d %d 0 R", i+1, id))
	}
	resources := fmt.Sprintf("<< /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> /XObject << %s >> >>", f1, f2, f3, strings.Join(xobjects, " "))
	var kids []string
	for i, ops := range d.pages {
		footer := fmt.Sprintf("BT 0.42 0.45 0.5 rg /F1 8 Tf %.1f 32 Td (%s) Tj ET", margin, esc(fmt.Sprintf("%s  ·  Page %d of %d", d.footer, i+1, len(d.pages))))
		content := []byte(strings.Join(append(ops, footer), "\n"))
		cid := add(fmt.Sprintf("<< /Length %d >>", len(content)))
		streams[cid] = content
		pid := add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources %s /Contents %d 0 R >>", pageW, pageH, resources, cid))
		kids = append(kids, fmt.Sprintf("%d 0 R", pid))
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids))

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\n", i+1, o)
		if s, ok := streams[i+1]; ok {
			out.WriteString("stream\n")
			out.Write(s)
			out.WriteString("\nendstream\n")
		}
		out.WriteString("endobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return out.Bytes()
}

// esc encodes text for a PDF string in WinAnsi; unsupported runes become '?'.
func esc(s string) string {
	var b strings.Builder
	for _, r := range s {
		c, ok := winAnsi(r)
		if !ok {
			c = '?'
		}
		switch {
		case c == '(' || c == ')' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c > 126:
			fmt.Fprintf(&b, "\\%03o", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func winAnsi(r rune) (byte, bool) {
	switch {
	case r == '\t':
		return ' ', true
	case r >= 32 && r <= 126, r >= 0xA0 && r <= 0xFF:
		return byte(r), true
	}
	special := map[rune]byte{'€': 0x80, '‚': 0x82, '„': 0x84, '…': 0x85, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97, '™': 0x99, '·': 0xB7}
	c, ok := special[r]
	return c, ok
}

// Helvetica advance widths for ASCII 32..126 (per 1000 em).
var helv = [95]int{278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015,
	667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
	278, 278, 278, 469, 556, 333,
	556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
	334, 260, 334, 584}

func runeWidth(r rune, bold, mono bool) float64 {
	if mono {
		return 600
	}
	w := 556
	if r >= 32 && r <= 126 {
		w = helv[r-32]
	}
	if bold {
		return float64(w) * 1.06
	}
	return float64(w)
}

func textWidth(s string, size float64, bold bool) float64 {
	t := 0.0
	for _, r := range s {
		t += runeWidth(r, bold, false)
	}
	return t * size / 1000
}

// wrap splits a paragraph into lines that fit width points.
func wrap(s string, size float64, bold, mono bool, width float64) []string {
	if s == "" {
		return []string{""}
	}
	var lines []string
	var cur strings.Builder
	curW := 0.0
	space := runeWidth(' ', bold, mono) * size / 1000
	for _, word := range strings.Fields(s) {
		ww := 0.0
		for _, r := range word {
			ww += runeWidth(r, bold, mono) * size / 1000
		}
		// Break words longer than a line (hashes, URLs).
		for ww > width {
			if cur.Len() > 0 {
				lines = append(lines, cur.String())
				cur.Reset()
				curW = 0
			}
			part, rest, pw := "", word, 0.0
			for len(rest) > 0 {
				r, n := utf8.DecodeRuneInString(rest)
				rw := runeWidth(r, bold, mono) * size / 1000
				if pw+rw > width && part != "" {
					break
				}
				part += rest[:n]
				rest = rest[n:]
				pw += rw
			}
			lines = append(lines, part)
			word = rest
			ww -= pw
		}
		if word == "" {
			continue
		}
		if cur.Len() > 0 && curW+space+ww > width {
			lines = append(lines, cur.String())
			cur.Reset()
			curW = 0
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
			curW += space
		}
		cur.WriteString(word)
		curW += ww
	}
	if cur.Len() > 0 || len(lines) == 0 {
		lines = append(lines, cur.String())
	}
	return lines
}
