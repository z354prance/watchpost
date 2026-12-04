package investigate

import (
	_ "embed"
	"strings"
	"sync"
)

// The Public Suffix List (https://publicsuffix.org, MPL-2.0), embedded
// unchanged. It says where registered names start: example.co.uk under
// co.uk, and, in its private section, user sites under hosting platforms
// such as evil.github.io under github.io.
//
//go:embed public_suffix_list.dat
var pslData string

type pslRule struct {
	exception, wildcard, private bool
}

var (
	pslOnce  sync.Once
	pslRules map[string]pslRule
)

func loadPSL() {
	pslRules = make(map[string]pslRule, 10000)
	private := false
	for _, line := range strings.Split(pslData, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "===BEGIN PRIVATE DOMAINS==="):
			private = true
			continue
		case line == "" || strings.HasPrefix(line, "//"):
			continue
		}
		if f := strings.Fields(line); len(f) > 0 {
			line = strings.ToLower(f[0])
		}
		r := pslRule{private: private}
		if strings.HasPrefix(line, "!") {
			r.exception, line = true, line[1:]
		} else if strings.HasPrefix(line, "*.") {
			r.wildcard, line = true, line[2:]
		}
		if line == "" || !isASCII(line) {
			continue // IDN rules; hosts reach us as xn-- labels
		}
		old, seen := pslRules[line]
		if seen {
			// A name can carry both a plain and a wildcard rule.
			r.wildcard = r.wildcard || old.wildcard
			r.exception = r.exception || old.exception
			r.private = r.private && old.private
		}
		pslRules[line] = r
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// publicSuffix returns the public suffix of host, using ICANN rules only or
// also the private section (hosting platforms, dynamic DNS and the like).
func publicSuffix(host string, withPrivate bool) string {
	pslOnce.Do(loadPSL)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	labels := strings.Split(host, ".")
	// Longest match wins; an exception rule makes its parent the suffix.
	for i := 0; i < len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		r, ok := pslRules[name]
		if ok && r.private && !withPrivate {
			ok = false
		}
		if ok && r.exception {
			return strings.Join(labels[i+1:], ".")
		}
		if i > 0 {
			if w, wok := pslRules[strings.Join(labels[i:], ".")]; wok && w.wildcard && (withPrivate || !w.private) {
				// *.name: one more label is part of the suffix, unless an
				// exception for that label exists (checked at i-1 above).
				if e, eok := pslRules[strings.Join(labels[i-1:], ".")]; !(eok && e.exception) {
					return strings.Join(labels[i-1:], ".")
				}
			}
		}
		if ok && !r.wildcard {
			return name
		}
		if ok && r.wildcard {
			// The name itself is listed only as a wildcard parent: it's a
			// suffix too when nothing longer matched.
			return name
		}
	}
	// Unlisted top-level domains count as public suffixes.
	return labels[len(labels)-1]
}

func registered(host string, withPrivate bool) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || !strings.Contains(host, ".") {
		return host
	}
	suffix := publicSuffix(host, withPrivate)
	if suffix == host || !strings.HasSuffix(host, "."+suffix) {
		return host
	}
	rest := strings.TrimSuffix(host, "."+suffix)
	if i := strings.LastIndex(rest, "."); i >= 0 {
		rest = rest[i+1:]
	}
	return rest + "." + suffix
}

// KnownTLD says whether host ends in a real top-level domain (one in the
// Public Suffix List's ICANN section, or an IDN TLD in xn-- form). Text glued
// together from HTML ("example.com" + "optimized") makes names like
// example.comoptimized, which this rejects.
func KnownTLD(host string) bool {
	pslOnce.Do(loadPSL)
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	tld := host[strings.LastIndex(host, ".")+1:]
	if tld == "" {
		return false
	}
	if strings.HasPrefix(tld, "xn--") || tld == "example" || tld == "test" {
		return true // IDN TLDs, and the RFC 2606 names used in samples and tests
	}
	r, ok := pslRules[tld]
	return ok && !r.private && !r.exception
}

// RegisteredDomain is the name registered with a registrar: login.evil.co.uk
// gives evil.co.uk, and evil.github.io gives github.io.
func RegisteredDomain(host string) string { return registered(host, false) }

// SiteDomain is the root domain of the site itself: like RegisteredDomain,
// but a customer's site on a hosting platform keeps its own name, so
// evil.github.io stays evil.github.io (report it to the platform).
func SiteDomain(host string) string { return registered(host, true) }

// OnPlatform says whether host is a customer site on a platform in the
// list's private section (github.io, blogspot.com, herokuapp.com...).
func OnPlatform(host string) bool { return SiteDomain(host) != RegisteredDomain(host) }
