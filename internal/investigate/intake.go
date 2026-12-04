package investigate

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Helpers for turning a reported email into a case: what thread it belongs
// to, and what it reports.

var (
	subjectPrefix = regexp.MustCompile(`(?i)^\s*(?:(?:re|fw|fwd|aw|sv|vs|wg|tr|rv|antw|antwort|odp|ref|res|enc|r)(?:\s*\[\d+\]|\s*\(\d+\))?\s*[:：]\s*|\[(?:external|ext|extern|external email|spam|suspicious|caution|warning|phish(?:ing)?|outside)\]\s*|(?:external|caution|warning)\s*[:：-]\s*)`)
	spaceRun      = regexp.MustCompile(`\s+`)
	replyPrefix   = regexp.MustCompile(`(?i)^\s*(?:\[[^\]]{1,30}\]\s*)*(?:re|aw|sv|vs|antw|odp|res|r)(?:\s*\[\d+\])?\s*[:：]`)
)

// StripSubjectPrefixes removes reply and forward prefixes and mail-filter
// tags such as [EXTERNAL] from the start of a subject, keeping the rest as is.
func StripSubjectPrefixes(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i < 12; i++ {
		t := subjectPrefix.ReplaceAllString(s, "")
		if t == s {
			break
		}
		s = strings.TrimSpace(t)
	}
	return s
}

// NormalizeSubject is the subject without prefixes or tags, lower case with
// single spaces, so replies share their original's subject.
func NormalizeSubject(s string) string {
	return strings.ToLower(spaceRun.ReplaceAllString(StripSubjectPrefixes(s), " "))
}

// LooksLikeReply says whether a subject starts like a reply ("Re:", "AW:"...).
func LooksLikeReply(subject string) bool { return replyPrefix.MatchString(subject) }

// ThreadIndexRoot returns the conversation part of Outlook's Thread-Index
// header (its first 22 bytes), which every message in a thread shares.
func ThreadIndexRoot(h string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h))
	if err != nil || len(b) < 22 {
		return ""
	}
	return hex.EncodeToString(b[:22])
}

// UnwrapLink returns the real address behind link-protection wrappers:
// Microsoft Safe Links, Proofpoint URL Defense, Mimecast-style ?url= and
// Google redirect links. Other links come back unchanged.
func UnwrapLink(raw string) string {
	for i := 0; i < 3; i++ {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return raw
		}
		host := strings.ToLower(u.Hostname())
		q := u.Query()
		next := ""
		switch {
		case strings.HasSuffix(host, "safelinks.protection.outlook.com"):
			next = q.Get("url")
		case host == "urldefense.com" || host == "urldefense.proofpoint.com":
			if strings.HasPrefix(u.Path, "/v3/__") {
				p := strings.TrimPrefix(raw[strings.Index(raw, "/v3/__"):], "/v3/__")
				if i := strings.Index(p, "__;"); i > 0 {
					next = p[:i]
				} else if i := strings.Index(p, "__"); i > 0 {
					next = p[:i]
				}
			} else if v := q.Get("u"); v != "" {
				// v2: "-" for "%" and "_" for "/".
				v = strings.NewReplacer("-", "%", "_", "/").Replace(v)
				next, _ = url.QueryUnescape(v)
			}
		case (host == "www.google.com" || host == "google.com") && u.Path == "/url":
			next = q.Get("q")
			if next == "" {
				next = q.Get("url")
			}
		case strings.Contains(host, "mimecast") || strings.Contains(host, "linkprotect") || strings.Contains(host, "clicktime"):
			next = q.Get("url")
			if next == "" {
				next = q.Get("domain")
			}
		}
		if next == "" || next == raw {
			return raw
		}
		raw = next
	}
	return raw
}

// Reported is what an email reports, most likely first.
type Reported struct {
	Domains []string // hosts, e.g. login.evil.example
	URLs    []string
	IPs     []string
	// AsSent is how each host first appeared in the message: the link or
	// name exactly as written, defanged or not.
	AsSent map[string]string
	// Disguised is true when a link's text shows one site and it goes to
	// another, the mark of a phishing email.
	Disguised bool
}

var (
	urlInText    = regexp.MustCompile(`(?i)\b(?:https?|hxxps?|hxxp|h\[tt\]ps?|meow)\s*(?:\[:\]|\[://\]|:)\s*(?://|\[/\]\[/\])?(?:\[\.\]|\(\.\)|\[dot\]|\[/\]|[^\s"'<>()\[\]])+`)
	defangedHost = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]*(?:\s*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\.)\s*[a-z0-9-]+)*\s*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s*[a-z]{2,24}\b`)
	plainHost    = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	ipv4InText   = regexp.MustCompile(`\b(?:\d{1,3}(?:\.|\[\.\]|\(\.\))){3}\d{1,3}\b`)
	emailInText  = regexp.MustCompile(`(?i)[a-z0-9._%+-]+(?:@|\[@\]|\(@\)|\[at\])[a-z0-9.-]+(?:\.|\[\.\])[a-z]{2,}`)
	fileExts     = map[string]bool{"png": true, "jpg": true, "jpeg": true, "gif": true, "pdf": true, "doc": true, "docx": true, "txt": true, "html": true, "htm": true, "php": true, "exe": true, "zip": true, "eml": true, "msg": true, "xls": true, "xlsx": true, "csv": true, "js": true, "css": true, "webp": true, "bmp": true, "svg": true, "json": true, "xml": true, "aspx": true, "asp": true, "jsp": true, "rar": true, "7z": true, "mp4": true, "mov": true, "ics": true, "dll": true, "bin": true, "iso": true, "py": true, "sh": true}
	// Domains that turn up in reports without being what's reported:
	// webmail, link wrappers, standards bodies and abuse-handling bodies.
	notReported = map[string]bool{"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true, "msn.com": true,
		"yahoo.com": true, "ymail.com": true, "icloud.com": true, "me.com": true, "aol.com": true, "proton.me": true, "protonmail.com": true, "gmx.com": true, "gmx.net": true,
		"mail.com": true, "zoho.com": true, "yandex.com": true, "yandex.ru": true, "mail.ru": true, "fastmail.com": true, "comcast.net": true, "att.net": true, "verizon.net": true,
		"icann.org": true, "rrsg.org": true, "w3.org": true, "schema.org": true, "xmlsoap.org": true, "openxmlformats.org": true, "purl.org": true, "iana.org": true,
		"outlook.office.com": true, "office.com": true, "office365.com": true, "aka.ms": true, "urldefense.com": true, "proofpoint.com": true, "mimecast.com": true,
		"spamcop.net": true, "abuseipdb.com": true, "virustotal.com": true, "urlscan.io": true, "phishtank.org": true, "apwg.org": true, "google.com": true}
)

var disguisedText = regexp.MustCompile(`(?i)(?:[a-z0-9-]+\.)+[a-z]{2,}`)

// Sites that mostly appear in signatures and footers: kept, but ranked last.
var lowValue = map[string]bool{"linkedin.com": true, "facebook.com": true, "twitter.com": true, "x.com": true, "instagram.com": true, "youtube.com": true,
	"microsoft.com": true, "apple.com": true, "tiktok.com": true, "github.com": true, "wikipedia.org": true, "bit.ly": false}

func registrable(host string) string { return RegisteredDomain(host) }

var signOff = regexp.MustCompile(`(?im)^\s*(--\s*$|(best|kind|warm)?\s*regards\b|thanks?( you)?,?\s*$|many thanks|cheers,?\s*$|sincerely|yours (truly|faithfully)|mit freundlichen gr(ü|ue)(ß|ss)en|freundliche gr(ü|ue)(ß|ss)e|beste gr(ü|ue)(ß|ss)e|cordialement|saludos|atentamente|distinti saluti|cordiali saluti|met vriendelijke groet|med vänlig hälsning|pozdrawiam|s pozdravem|sent from my )`)

// Copyright and legal footer lines: the brand's own site, not what's reported.
var footerLine = regexp.MustCompile(`(?im)^.*(©|&copy;|\(c\)\s*\d{4}|\bcopyright\s*(?:\(c\)|\d{4})|all rights reserved|alle rechte vorbehalten|tous droits réservés|todos los derechos reservados|無断転載|著作権|版权所有|저작권).*$`)

// splitFooter takes copyright and legal footer lines out of a text.
func splitFooter(text string) (body, footer string) {
	var f []string
	body = footerLine.ReplaceAllStringFunc(text, func(m string) string {
		f = append(f, m)
		return ""
	})
	return body, strings.Join(f, "\n")
}

// splitSignature separates a message's text from its sign-off and signature,
// at the last sign-off line in the second half of the text.
func splitSignature(text string) (body, signature string) {
	locs := signOff.FindAllStringIndex(text, -1)
	for i := len(locs) - 1; i >= 0; i-- {
		if locs[i][0] >= len(text)/3 {
			return text[:locs[i][0]], text[locs[i][0]:]
		}
	}
	return text, ""
}

var officialTLD = regexp.MustCompile(`(?i)(^|\.)(gov|mil|edu|int|police\.uk|gov\.[a-z]{2}|gv\.[a-z]{2}|gouv\.[a-z]{2}|gob\.[a-z]{2}|govt\.[a-z]{2}|go\.[a-z]{2}|ac\.[a-z]{2}|edu\.[a-z]{2}|bund\.de|europa\.eu|polizei\.[a-z]{2,3}|police\.[a-z]{2,3}|justice\.[a-z]{2,3})$`)

// officialDomain is a government, police, military or education domain:
// in reports these are the reporter's own (a police signature, a court's
// site), almost never what's reported. They're still listed, ranked last.
func officialDomain(d string) bool { return officialTLD.MatchString(d) }

// WeakTarget says a domain shouldn't be a case's target on its own: an
// official (government, police, education) domain or a signature link site.
func WeakTarget(d string) bool { return officialDomain(d) || lowValue[registrable(d)] }

// FindReported reads the subject, the new text of a message (without quoted
// replies), the whole text and the links found in its HTML, and lists the
// domains, URLs and IPs it reports. Domains of the people on the message,
// of ours and of webmail and link-protection services are left out.
// Defanged domains come first (reporters defang what they report), then
// link hosts, then domains named in the subject and the text.
func FindReported(subject, fresh, full string, links []string, exclude []string) Reported {
	ls := make([]EmailLink, 0, len(links))
	for _, l := range links {
		ls = append(ls, EmailLink{URL: l})
	}
	return FindReportedLinks(subject, fresh, full, ls, exclude)
}

// FindReportedLinks is FindReported with the links' visible text, so a link
// whose text shows one site but goes to another (a disguised link) counts
// strongly for where it goes, and the site it pretends to be counts little.
func FindReportedLinks(subject, fresh, full string, links []EmailLink, exclude []string) Reported {
	skip := map[string]bool{}
	for _, e := range exclude {
		e = strings.ToLower(strings.Trim(strings.TrimSpace(e), "<>\" "))
		if _, d, ok := strings.Cut(e, "@"); ok {
			e = d
		}
		if e != "" {
			skip[e] = true
			skip[registrable(e)] = true
		}
	}
	score := map[string]int{}
	order := []string{}
	asSent := map[string]string{}
	remember := func(h, written string) {
		if _, ok := asSent[h]; !ok {
			if r := []rune(strings.TrimSpace(written)); len(r) > 300 {
				written = string(r[:300]) + "…"
			}
			asSent[h] = strings.TrimSpace(written)
		}
	}
	accept := func(h string) (string, bool) {
		t, err := TargetFor("domain", h)
		if err != nil || t.Kind != "domain" || !strings.Contains(t.Value, ".") {
			return "", false
		}
		d := t.Value
		tld := d[strings.LastIndex(d, ".")+1:]
		if fileExts[tld] || !KnownTLD(d) || notReported[d] || notReported[registrable(d)] || skip[d] || skip[registrable(d)] {
			return "", false
		}
		return d, true
	}
	// Each domain earns credit once per part of the message (subject, new
	// text, links, whole text), at the best rate it earned there, so a brand
	// repeated in a footer or a page of links can't outweigh the one site
	// a report names.
	source := ""
	credited := map[string]int{}
	addHost := func(h string, points int) {
		d, ok := accept(h)
		if !ok {
			return
		}
		remember(d, h)
		if _, seen := score[d]; !seen {
			order = append(order, d)
			score[d] = 0
		}
		if lowValue[registrable(d)] || officialDomain(d) {
			points = 0
		}
		key := source + "|" + d
		if prev, ok := credited[key]; ok {
			if points <= prev {
				return
			}
			score[d] -= prev
		}
		credited[key] = points
		score[d] += points
	}
	var urls []string
	seenURL := map[string]bool{}
	addURL := func(raw string, points int) {
		written := strings.TrimRight(raw, ".,;:!?)]}'\"")
		raw = UnwrapLink(Refang(written))
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		d, ok := accept(u.Hostname())
		if !ok {
			return
		}
		if UnwrapLink(Refang(written)) != Refang(written) {
			written = raw // a Safe Links-style wrapper: keep the real link
		}
		remember(d, written)
		addHost(u.Hostname(), points)
		if !seenURL[raw] && len(urls) < 25 {
			seenURL[raw] = true
			urls = append(urls, raw)
		}
	}
	// Removed from the text once read so plain-domain matching doesn't count
	// them twice.
	scan := func(name, text string, weight int) {
		if text == "" {
			return
		}
		source = name
		// Reporters defang what they report: a defanged link or name is the
		// strongest sign of what the report is about.
		for _, m := range urlInText.FindAllString(text, 100) {
			p := 6 * weight
			if Refang(m) != m {
				p += 60
			}
			addURL(m, p)
		}
		for _, m := range defangedHost.FindAllString(text, 50) {
			addHost(m, 8*weight+60)
		}
		for _, m := range emailInText.FindAllString(text, 50) {
			// Addresses named in a report point at the domain only weakly.
			if _, d, ok := strings.Cut(Refang(m), "@"); ok {
				addHost(d, weight)
			}
		}
		plain := urlInText.ReplaceAllString(Refang(text), " ")
		plain = emailInText.ReplaceAllString(plain, " ")
		for _, m := range plainHost.FindAllString(plain, 200) {
			addHost(m, 2*weight)
		}
	}
	body, signature := splitSignature(fresh)
	body, footer := splitFooter(body)
	fullBody, fullFooter := splitFooter(full)
	scan("subject", subject, 4)
	scan("fresh", body, 3)
	scan("signature", signature+"\n"+footer, 0)
	source = "links"
	disguised := false
	pretended := map[string]bool{}
	for _, l := range links {
		if !l.Mismatch {
			addURL(l.URL, 5)
			continue
		}
		// Shows one site, goes to another: where it goes is what's reported.
		disguised = true
		addURL(l.URL, 40)
		if m := disguisedText.FindString(l.Text); m != "" {
			if d, ok := accept(Refang(m)); ok {
				pretended[d] = true
			}
		}
	}
	scan("full", fullBody, 1)
	scan("footer", fullFooter, 0)
	// The site a disguised link pretends to be is the brand being
	// impersonated: keep it, but far down the list.
	for d := range pretended {
		if score[d] < 60 { // unless the report itself named it defanged
			score[d] /= 4
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return score[order[i]] > score[order[j]] })
	hostScore := func(raw string) int {
		if u, err := url.Parse(raw); err == nil {
			if t, err := TargetFor("domain", u.Hostname()); err == nil {
				return score[t.Value]
			}
		}
		return 0
	}
	sort.SliceStable(urls, func(i, j int) bool { return hostScore(urls[i]) > hostScore(urls[j]) })
	out := Reported{URLs: urls, AsSent: asSent, Disguised: disguised}
	if len(order) > 25 {
		order = order[:25]
	}
	out.Domains = order
	seenIP := map[string]bool{}
	for _, text := range []string{subject, fresh, full} {
		for _, m := range ipv4InText.FindAllString(text, 50) {
			ip := Refang(m)
			if addr, err := netip.ParseAddr(ip); err == nil && IsPublic(addr) && net.ParseIP(ip) != nil && !seenIP[ip] && len(out.IPs) < 10 {
				seenIP[ip] = true
				out.IPs = append(out.IPs, ip)
			}
		}
	}
	return out
}

// AbuseCategories names what a report seems to be about, from its words.
// Copyright and legal footer lines are left out: "Copyright © Brand" in a
// phishing email's footer doesn't make it a copyright complaint.
func AbuseCategories(text string) []string {
	text, _ = splitFooter(text)
	t := strings.ToLower(text)
	var out []string
	for _, c := range []struct {
		name  string
		words []string
	}{
		{"phishing", []string{"phish", "credential", "login page", "fake login", "harvest", "impersonat"}},
		{"malware", []string{"malware", "virus", "trojan", "ransomware", "payload", "c2 ", "command and control", "botnet", "malicious file"}},
		{"spam", []string{"spam", "unsolicited", "bulk email", "unsubscribe"}},
		{"fraud", []string{"fraud", "scam", "fake shop", "fake store", "counterfeit", "advance fee"}},
		{"trademark", []string{"trademark", "brand abuse", "infring"}},
		{"copyright", []string{"copyright", "dmca", "pirat"}},
	} {
		for _, w := range c.words {
			if strings.Contains(t, w) {
				out = append(out, c.name)
				break
			}
		}
	}
	return out
}
