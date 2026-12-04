package web

import (
	"os"
	"regexp"
	"strings"
)

// Internal mail: messages from the company's own domains (colleagues, legal)
// arriving in a watched inbox. They are never skipped as junk, the company's
// domains are never a case's target, merging by sender looks past the
// colleague to the original reporter of a forwarded report, and a chain of
// internal messages on one topic stays in one case.

var defaultInternalDomains = []string{"epik.com", "domainregistry.com", "corporatetools.com"}

// internalDomains comes from INTERNAL_DOMAINS (comma or space separated), or
// the defaults above.
func internalDomains() []string {
	raw := strings.TrimSpace(os.Getenv("INTERNAL_DOMAINS"))
	if raw == "" {
		return defaultInternalDomains
	}
	var out []string
	for _, d := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		if d = strings.Trim(strings.ToLower(d), ".@ "); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// isInternal says whether an address or domain belongs to one of the
// company's domains (subdomains included).
func isInternal(addrOrDomain string) bool {
	d := strings.ToLower(strings.TrimSpace(addrOrDomain))
	if _, after, ok := strings.Cut(d, "@"); ok {
		d = after
	}
	d = strings.Trim(d, ".<> ")
	if d == "" {
		return false
	}
	for _, own := range internalDomains() {
		if d == own || strings.HasSuffix(d, "."+own) {
			return true
		}
	}
	return false
}

// senderAddr is the first address in a From header, lower case.
func senderAddr(from string) string {
	if a := parseAddrs(from); len(a) > 0 {
		return a[0]
	}
	return ""
}

// "From:" lines that start a forwarded or quoted message, in the languages
// mail clients use, with or without Outlook's bold markers or "> " quoting.
var forwardedFromRe = regexp.MustCompile(`(?im)^[>\s]*\*{0,2}(?:from|von|de|van|da|od|från|fra|от|差出人|发件人|寄件者|보낸 사람)\s*\*{0,2}\s*[:：]\s*\*{0,2}(.+)$`)

// forwardedReporter finds who originally sent a report that a colleague
// forwarded: the first sender inside the forwarded text who isn't
// internal. It returns the header value as written and the address.
func forwardedReporter(body string) (asWritten, addr string) {
	for _, m := range forwardedFromRe.FindAllStringSubmatch(body, 20) {
		v := strings.Trim(strings.TrimSpace(m[1]), "*")
		// Outlook writes "Name [mailto:x@y]" or "Name <x@y>"; plain text
		// clients write the address alone.
		v = strings.NewReplacer("[mailto:", "<", "mailto:", "", "]", ">").Replace(v)
		for _, x := range parseAddrs(v) {
			if strings.Contains(x, "@") && !isInternal(x) {
				return strings.TrimSpace(v), x
			}
		}
		if i, j := strings.LastIndex(v, "<"), strings.LastIndex(v, ">"); i >= 0 && j > i {
			if x := strings.ToLower(strings.TrimSpace(v[i+1 : j])); strings.Contains(x, "@") && !isInternal(x) {
				return strings.TrimSpace(v), x
			}
		}
	}
	return "", ""
}
