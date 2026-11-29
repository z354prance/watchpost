// Package pdftext pulls readable text out of simple PDFs: content streams
// that are uncompressed or Flate-compressed and draw text with ordinary
// single-byte fonts. It doesn't handle CID fonts, custom encodings or
// encryption; callers must check the result looks like real text.
package pdftext

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
)

var streamRe = regexp.MustCompile(`(?s)<<(.{0,800}?)>>\s*stream\r?\n`)

// Extract returns the text of the PDF, page streams in file order.
func Extract(data []byte) (string, error) {
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return "", errors.New("not a PDF")
	}
	if bytes.Contains(data, []byte("/Encrypt")) {
		return "", errors.New("the PDF is encrypted")
	}
	var out strings.Builder
	total := 0
	for _, m := range streamRe.FindAllSubmatchIndex(data, -1) {
		dict := data[m[2]:m[3]]
		start := m[1]
		end := bytes.Index(data[start:], []byte("endstream"))
		if end < 0 {
			break
		}
		raw := data[start : start+end]
		if bytes.Contains(dict, []byte("/Image")) || bytes.Contains(dict, []byte("/FontFile")) || bytes.Contains(dict, []byte("/Length1")) {
			continue
		}
		switch {
		case bytes.Contains(dict, []byte("/FlateDecode")):
			if bytes.Contains(dict, []byte("/DecodeParms")) || bytes.Count(dict, []byte("/Filter")) > 1 && bytes.Contains(dict, []byte("[")) && !bytes.Contains(dict, []byte("[/FlateDecode]")) && !bytes.Contains(dict, []byte("[ /FlateDecode ]")) {
				continue
			}
			zr, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				continue
			}
			dec, _ := io.ReadAll(io.LimitReader(zr, 8<<20))
			zr.Close()
			raw = dec
		case bytes.Contains(dict, []byte("/Filter")):
			continue
		}
		if !bytes.Contains(raw, []byte("BT")) {
			continue
		}
		t := contentText(raw)
		total += len(t)
		if total > 4<<20 {
			break
		}
		if strings.TrimSpace(t) != "" {
			out.WriteString(t)
			out.WriteString("\n\n")
		}
	}
	return tidy(out.String()), nil
}

// contentText walks a content stream's text operators.
func contentText(s []byte) string {
	var out strings.Builder
	var operands []string // pending string operands
	var arrayParts []string
	inArray := false
	lastNum := 0.0
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '(':
			str, n := readLiteral(s[i:])
			i += n
			if inArray {
				arrayParts = append(arrayParts, str)
			} else {
				operands = append(operands, str)
			}
		case c == '<' && i+1 < len(s) && s[i+1] != '<':
			j := bytes.IndexByte(s[i:], '>')
			if j < 0 {
				return out.String()
			}
			str := readHex(s[i+1 : i+j])
			i += j + 1
			if inArray {
				arrayParts = append(arrayParts, str)
			} else {
				operands = append(operands, str)
			}
		case c == '[':
			inArray, arrayParts = true, nil
			i++
		case c == ']':
			inArray = false
			operands = append(operands, strings.Join(arrayParts, ""))
			i++
		case c == '%':
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
		case c == '-' || c == '.' || (c >= '0' && c <= '9'):
			j := i + 1
			for j < len(s) && (s[j] == '.' || (s[j] >= '0' && s[j] <= '9')) {
				j++
			}
			var f float64
			neg := c == '-'
			num := string(s[i:j])
			if neg {
				num = num[1:]
			}
			whole, frac, _ := strings.Cut(num, ".")
			for _, d := range whole {
				f = f*10 + float64(d-'0')
			}
			div := 1.0
			for _, d := range frac {
				div *= 10
				f += float64(d-'0') / div
			}
			if neg {
				f = -f
			}
			lastNum = f
			if inArray && f < -180 {
				arrayParts = append(arrayParts, " ")
			}
			i = j
		case isLetter(c) || c == '\'' || c == '"' || c == '*':
			j := i + 1
			for j < len(s) && (isLetter(s[j]) || s[j] == '*') {
				j++
			}
			op := string(s[i:j])
			i = j
			switch op {
			case "Tj", "TJ":
				for _, o := range operands {
					out.WriteString(o)
				}
			case "'", "\"":
				out.WriteString("\n")
				for _, o := range operands {
					out.WriteString(o)
				}
			case "Td", "TD":
				if lastNum != 0 {
					out.WriteString("\n")
				} else {
					out.WriteString(" ")
				}
			case "T*", "ET":
				out.WriteString("\n")
			case "Tm":
				out.WriteString("\n")
			}
			operands = nil
		default:
			i++
		}
	}
	return out.String()
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func readLiteral(s []byte) (string, int) {
	var b []byte
	depth := 0
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			e := s[i]
			switch e {
			case 'n':
				b = append(b, '\n')
			case 'r':
				b = append(b, '\r')
			case 't':
				b = append(b, '\t')
			case 'b', 'f':
			case '\r', '\n':
			default:
				if e >= '0' && e <= '7' {
					v := 0
					k := 0
					for k < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7' {
						v = v*8 + int(s[i]-'0')
						i++
						k++
					}
					i--
					b = append(b, byte(v))
				} else {
					b = append(b, e)
				}
			}
		case c == '(':
			depth++
			if depth > 1 {
				b = append(b, c)
			}
		case c == ')':
			depth--
			if depth == 0 {
				return decode(b), i + 1
			}
			b = append(b, c)
		default:
			b = append(b, c)
		}
		i++
	}
	return decode(b), i
}

func readHex(h []byte) string {
	var clean []byte
	for _, c := range h {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			clean = append(clean, c)
		}
	}
	if len(clean)%2 == 1 {
		clean = append(clean, '0')
	}
	b := make([]byte, len(clean)/2)
	for i := range b {
		b[i] = unhex(clean[2*i])<<4 | unhex(clean[2*i+1])
	}
	return decode(b)
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// decode reads bytes as WinAnsi (close enough to the standard encodings).
func decode(b []byte) string {
	r := make([]rune, 0, len(b))
	for _, c := range b {
		switch {
		case c == 0x91 || c == 0x92:
			r = append(r, '\'')
		case c == 0x93 || c == 0x94:
			r = append(r, '"')
		case c == 0x95:
			r = append(r, '•')
		case c == 0x96 || c == 0x97:
			r = append(r, '-')
		case c < 0x20 && c != '\n' && c != '\t':
		default:
			r = append(r, rune(c))
		}
	}
	return string(r)
}

var blankLines = regexp.MustCompile(`\n{3,}`)

func tidy(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.Join(strings.Fields(l), " ")
	}
	return strings.TrimSpace(blankLines.ReplaceAllString(strings.Join(lines, "\n"), "\n\n"))
}

// Readable reports whether text looks like real prose rather than glyph codes.
func Readable(s string) bool {
	letters, other := 0, 0
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) && r < 0x250:
			letters++
		case unicode.IsSpace(r) || unicode.IsDigit(r) || strings.ContainsRune(".,;:()'\"-§/&%$[]", r):
		default:
			other++
		}
	}
	return letters > 200 && other*10 < letters && strings.Count(s, " ")*12 > letters
}
