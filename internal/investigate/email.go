package investigate

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// EmailAnalysis is a reading of an untrusted message. Headers can be forged,
// so routing and authentication lines are what the message claims, not
// verified facts. Nothing is rendered, fetched or executed.
type EmailAnalysis struct {
	Subject     string            `json:"subject"`
	From        string            `json:"from"`
	To          string            `json:"to"`
	Cc          string            `json:"cc,omitempty"`
	InReplyTo   string            `json:"in_reply_to,omitempty"`
	References  []string          `json:"references,omitempty"`
	ThreadIndex string            `json:"-"`
	SentAt      *time.Time        `json:"sent_at,omitempty"`
	BodyText    string            `json:"-"`
	ReplyTo     string            `json:"reply_to,omitempty"`
	ReturnPath  string            `json:"return_path,omitempty"`
	Date        string            `json:"date"`
	MessageID   string            `json:"message_id"`
	Hops        []EmailHop        `json:"hops"`
	Auth        []string          `json:"authentication"`
	IPs         []string          `json:"public_ips"`
	Domains     []string          `json:"domains"`
	Links       []EmailLink       `json:"links"`
	Attachments []EmailAttachment `json:"attachments"`
	Warnings    []string          `json:"warnings"`
}

type EmailHop struct {
	From string `json:"from"`
	By   string `json:"by"`
	Date string `json:"date"`
}

type EmailLink struct {
	URL      string `json:"url"`
	Host     string `json:"host"`
	Text     string `json:"text,omitempty"`
	Mismatch bool   `json:"text_host_differs,omitempty"`
}

type EmailAttachment struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

const (
	maxParts    = 100
	maxDepth    = 8
	maxDecoded  = 20 << 20
	maxBodyText = 1 << 20
	maxLinks    = 50
)

var (
	ipv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	hopFromRe   = regexp.MustCompile(`(?i)\bfrom\s+([^\s;()]+)`)
	hopByRe     = regexp.MustCompile(`(?i)\bby\s+([^\s;()]+)`)
	hrefRe      = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	tagRe       = regexp.MustCompile(`(?s)<[^>]*>`)
	plainURLRe  = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"']+`)
	authClaimRe = regexp.MustCompile(`(?i)\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)`)
	hostTextRe  = regexp.MustCompile(`(?i)(?:[a-z0-9-]+\.)+[a-z]{2,}`)
	msgIDRe     = regexp.MustCompile(`<[^<>\s]+>`)
	blockTagRe  = regexp.MustCompile(`(?is)<(br|/p|/div|/tr|/li|/h[1-6])\b[^>]*>`)
	// Table cells and images sit side by side: keep a space between them so
	// their words don't run together ("example.com" + "optimized").
	cellTagRe = regexp.MustCompile(`(?is)<(/td|/th|img)\b[^>]*>`)
	dropTagRe = regexp.MustCompile(`(?is)<(script|style|head)\b.*?</(script|style|head)>`)
	blankRe   = regexp.MustCompile(`\n{3,}`)
)

func AnalyzeEmail(raw []byte) EmailAnalysis {
	out := EmailAnalysis{}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		out.Warnings = append(out.Warnings, "Could not read the message headers: "+err.Error())
		return out
	}
	dec := new(mime.WordDecoder)
	h := func(k string) string {
		v := msg.Header.Get(k)
		if d, err := dec.DecodeHeader(v); err == nil {
			v = d
		}
		return Visible(bounded(v, 500))
	}
	out.Subject, out.From, out.To, out.ReplyTo = h("Subject"), h("From"), h("To"), h("Reply-To")
	out.ReturnPath, out.Date, out.MessageID = h("Return-Path"), h("Date"), h("Message-Id")
	out.Cc = h("Cc")
	out.InReplyTo = strings.TrimSpace(msg.Header.Get("In-Reply-To"))
	out.ThreadIndex = strings.TrimSpace(msg.Header.Get("Thread-Index"))
	for _, id := range msgIDRe.FindAllString(msg.Header.Get("References")+" "+out.InReplyTo, 50) {
		if !containsStr(out.References, id) {
			out.References = append(out.References, id)
		}
	}
	if t, err := mail.ParseDate(msg.Header.Get("Date")); err == nil {
		u := t.UTC()
		out.SentAt = &u
	}

	ips := map[string]bool{}
	domains := map[string]bool{}
	addDomain := func(addr string) {
		if a, err := mail.ParseAddress(addr); err == nil {
			addr = a.Address
		}
		if at := strings.LastIndex(addr, "@"); at >= 0 {
			d := strings.ToLower(strings.Trim(addr[at+1:], "<> "))
			if validHostname(d) {
				domains[d] = true
			}
		}
	}
	addDomain(out.From)
	addDomain(out.ReplyTo)
	addDomain(out.ReturnPath)
	if out.ReplyTo != "" && domainOf(out.ReplyTo) != "" && domainOf(out.ReplyTo) != domainOf(out.From) {
		out.Warnings = append(out.Warnings, "Reply-To domain differs from the From domain.")
	}
	if out.ReturnPath != "" && domainOf(out.ReturnPath) != "" && domainOf(out.ReturnPath) != domainOf(out.From) {
		out.Warnings = append(out.Warnings, "Return-Path domain differs from the From domain.")
	}

	for i, rcv := range msg.Header["Received"] {
		if i >= 30 {
			break
		}
		rcv = strings.Join(strings.Fields(rcv), " ")
		hop := EmailHop{}
		if m := hopFromRe.FindStringSubmatch(rcv); m != nil {
			hop.From = bounded(m[1], 200)
		}
		if m := hopByRe.FindStringSubmatch(rcv); m != nil {
			hop.By = bounded(m[1], 200)
		}
		if semi := strings.LastIndex(rcv, ";"); semi >= 0 {
			hop.Date = strings.TrimSpace(rcv[semi+1:])
			if t, err := mail.ParseDate(hop.Date); err == nil {
				hop.Date = t.UTC().Format(time.RFC3339)
			}
		}
		for _, ip := range ipv4Re.FindAllString(rcv, -1) {
			if a, err := netip.ParseAddr(ip); err == nil && IsPublic(a) {
				ips[a.String()] = true
			}
		}
		out.Hops = append(out.Hops, hop)
	}
	for _, k := range []string{"Authentication-Results", "ARC-Authentication-Results"} {
		for _, v := range msg.Header[k] {
			for _, m := range authClaimRe.FindAllStringSubmatch(v, -1) {
				claim := strings.ToLower(m[1]) + "=" + strings.ToLower(m[2])
				if !containsStr(out.Auth, claim) {
					out.Auth = append(out.Auth, claim)
				}
			}
		}
	}
	for _, k := range []string{"X-Originating-IP", "X-Sender-IP"} {
		for _, ip := range ipv4Re.FindAllString(msg.Header.Get(k), -1) {
			if a, err := netip.ParseAddr(ip); err == nil && IsPublic(a) {
				ips[a.String()] = true
			}
		}
	}

	p := &parser{out: &out, want: -1}
	p.walk(textprotoHeader(msg.Header), msg.Body, 0)
	for _, l := range out.Links {
		if validHostname(l.Host) {
			domains[l.Host] = true
		}
	}
	out.BodyText = p.plain
	if strings.TrimSpace(out.BodyText) == "" {
		out.BodyText = p.html
	}
	out.BodyText = visibleText(strings.ReplaceAll(strings.ReplaceAll(out.BodyText, "\r\n", "\n"), "\r", "\n"))
	out.IPs = keys(ips)
	out.Domains = keys(domains)
	if p.truncated {
		out.Warnings = append(out.Warnings, "Analysis stopped at a size or part limit; results are partial.")
	}
	return out
}

func domainOf(addr string) string {
	if a, err := mail.ParseAddress(addr); err == nil {
		addr = a.Address
	}
	if at := strings.LastIndex(addr, "@"); at >= 0 {
		return strings.ToLower(strings.Trim(addr[at+1:], "<> "))
	}
	return ""
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

type header map[string][]string

func (h header) get(k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func textprotoHeader(h mail.Header) header { return header(h) }

type parser struct {
	want      int
	wantData  []byte
	plain     string
	html      string
	out       *EmailAnalysis
	parts     int
	decoded   int
	textBytes int
	truncated bool
}

func (p *parser) walk(h header, body io.Reader, depth int) {
	p.parts++
	if p.parts > maxParts || depth > maxDepth {
		p.truncated = true
		return
	}
	ctype := h.get("Content-Type")
	if ctype == "" {
		ctype = "text/plain"
	}
	media, params, err := mime.ParseMediaType(ctype)
	if err != nil {
		media = "application/octet-stream"
	}
	if strings.HasPrefix(media, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			part, err := mr.NextRawPart()
			if err != nil {
				return
			}
			p.walk(header(part.Header), part, depth+1)
			if p.truncated {
				return
			}
		}
	}
	data, err := io.ReadAll(io.LimitReader(decodeTransfer(h.get("Content-Transfer-Encoding"), body), int64(maxDecoded-p.decoded+1)))
	if err != nil {
		p.out.Warnings = append(p.out.Warnings, "A part could not be decoded.")
	}
	p.decoded += len(data)
	if p.decoded > maxDecoded {
		p.truncated = true
		return
	}
	disp, dparams, _ := mime.ParseMediaType(h.get("Content-Disposition"))
	name := dparams["filename"]
	if name == "" {
		name = params["name"]
	}
	if d, err := new(mime.WordDecoder).DecodeHeader(name); err == nil {
		name = d
	}
	isText := media == "text/plain" || media == "text/html"
	if disp == "attachment" || name != "" || !isText {
		if media == "message/rfc822" && name == "" {
			name = "attached message"
		}
		if p.want == len(p.out.Attachments) {
			p.wantData = data
		}
		sum := sha256.Sum256(data)
		p.out.Attachments = append(p.out.Attachments, EmailAttachment{
			Name: Visible(bounded(name, 200)), Type: media, Size: len(data), SHA256: hex.EncodeToString(sum[:]),
		})
		return
	}
	if p.textBytes+len(data) > maxBodyText {
		p.truncated = true
		data = data[:max(0, maxBodyText-p.textBytes)]
	}
	p.textBytes += len(data)
	text := string(data)
	if cs := strings.ToLower(params["charset"]); cs == "iso-8859-1" || cs == "latin1" || cs == "windows-1252" || cs == "us-ascii" {
		text = latin1(data)
	}
	if media == "text/plain" && p.plain == "" {
		p.plain = text
	} else if media == "text/html" && p.html == "" {
		p.html = htmlToText(text)
	}
	if media == "text/html" {
		for _, m := range hrefRe.FindAllSubmatch(data, -1) {
			text := strings.TrimSpace(tagRe.ReplaceAllString(string(m[2]), ""))
			p.link(htmlUnescape(string(m[1])), htmlUnescape(text))
		}
	} else {
		for _, m := range plainURLRe.FindAll(data, -1) {
			p.link(string(m), "")
		}
	}
}

func (p *parser) link(raw, text string) {
	if len(p.out.Links) >= maxLinks {
		p.truncated = true
		return
	}
	raw = strings.TrimSpace(raw)
	low := strings.ToLower(raw)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return
	}
	for _, l := range p.out.Links {
		if l.URL == raw {
			return
		}
	}
	insp, err := InspectURL(raw)
	if err != nil {
		return
	}
	l := EmailLink{URL: Visible(bounded(raw, 2000)), Host: insp.Host, Text: Visible(bounded(text, 200))}
	if m := hostTextRe.FindString(text); m != "" && !strings.EqualFold(strings.TrimPrefix(m, "www."), strings.TrimPrefix(insp.Host, "www.")) {
		l.Mismatch = true
	}
	p.out.Links = append(p.out.Links, l)
}

func decodeTransfer(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &stripSpace{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// stripSpace removes line breaks so base64 bodies decode.
type stripSpace struct{ r io.Reader }

func (s *stripSpace) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	j := 0
	for i := 0; i < n; i++ {
		switch p[i] {
		case '\r', '\n', ' ', '\t':
		default:
			p[j] = p[i]
			j++
		}
	}
	if j == 0 && err == nil && n > 0 {
		return s.Read(p)
	}
	return j, err
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ").Replace(s)
}

// htmlToText turns an HTML body into readable plain text without rendering it.
func htmlToText(s string) string {
	s = dropTagRe.ReplaceAllString(s, "")
	s = blockTagRe.ReplaceAllString(s, "\n")
	s = cellTagRe.ReplaceAllString(s, " ")
	s = tagRe.ReplaceAllString(s, "")
	s = htmlUnescape(s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(strings.Join(strings.Fields(l), " "))
	}
	return strings.TrimSpace(blankRe.ReplaceAllString(strings.Join(lines, "\n"), "\n\n"))
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// visibleText is Visible but keeps line breaks and tabs.
func visibleText(s string) string {
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(Visible(strings.ReplaceAll(p, "\t", "    ")), "    ", "    ")
	}
	out := strings.Join(parts, "\n")
	if len(out) > 200000 {
		out = out[:200000] + "\n[…text truncated for display; the original message is kept in full]"
	}
	return out
}

// ExtractAttachment returns the decoded bytes of the n-th attachment listed by
// AnalyzeEmail for the same message.
func ExtractAttachment(raw []byte, n int) (EmailAttachment, []byte, bool) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || n < 0 {
		return EmailAttachment{}, nil, false
	}
	out := EmailAnalysis{}
	p := &parser{out: &out, want: n}
	p.walk(textprotoHeader(msg.Header), msg.Body, 0)
	if n >= len(out.Attachments) || p.wantData == nil {
		return EmailAttachment{}, nil, false
	}
	return out.Attachments[n], p.wantData, true
}

// HTMLToText is htmlToText for other packages (for example the policy library).
func HTMLToText(s string) string { return htmlToText(s) }
