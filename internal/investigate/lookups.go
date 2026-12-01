// Package investigate holds Watchpost's passive investigation tools. None of
// them contact the investigated host: DNS questions go to the configured
// resolver, RDAP to the public bootstrap service, network context to Team
// Cymru's DNS service and reputation to the SpamCop DNS blocklist.
package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Target normalises what a case points at into the thing a lookup can use.
type Target struct {
	Kind  string // "domain" or "ip"
	Value string
}

// TargetFor extracts a lookup target from a case kind and its target text.
func TargetFor(kind, raw string) (Target, error) {
	raw = Refang(raw)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, errors.New("This case has no target to look up")
	}
	switch kind {
	case "ip":
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return Target{}, fmt.Errorf("%q is not an IP address", raw)
		}
		return Target{Kind: "ip", Value: addr.String()}, nil
	case "email":
		if at := strings.LastIndex(raw, "@"); at >= 0 {
			raw = raw[at+1:]
		}
	case "url":
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			if u2, err2 := url.Parse("http://" + raw); err2 == nil && u2.Hostname() != "" {
				u = u2
			} else {
				return Target{}, fmt.Errorf("%q has no hostname", raw)
			}
		}
		raw = u.Hostname()
		if addr, err := netip.ParseAddr(raw); err == nil {
			return Target{Kind: "ip", Value: addr.String()}, nil
		}
	case "domain":
		// A pasted link or address in a domain box means its host.
		if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#") {
			return TargetFor("url", raw)
		}
		if strings.Contains(raw, "@") {
			return TargetFor("email", raw)
		}
	default:
		return Target{}, fmt.Errorf("%s cases have no technical target", kind)
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		return Target{Kind: "ip", Value: addr.String()}, nil
	}
	if !validHostname(host) {
		return Target{}, fmt.Errorf("%q is not a valid domain name", host)
	}
	return Target{Kind: "domain", Value: host}, nil
}

func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// IsPublic reports whether an address is globally routable.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96", "100::/64"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

type Tools struct {
	Resolver *net.Resolver
	HTTP     *http.Client
	RDAPBase string
}

func New() *Tools {
	return &Tools{
		Resolver: net.DefaultResolver,
		HTTP: &http.Client{
			Timeout:   20 * time.Second,
			Transport: PublicOnlyTransport(),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return errors.New("refusing non-https redirect")
				}
				return nil
			},
		},
		RDAPBase: "https://rdap.org",
	}
}

// DNSResult is stored as JSON on the lookup record.
type DNSResult struct {
	Name    string              `json:"name"`
	Records map[string][]string `json:"records"`
	Errors  map[string]string   `json:"errors,omitempty"`
}

func (t *Tools) DNS(ctx context.Context, target Target) (DNSResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res := DNSResult{Name: target.Value, Records: map[string][]string{}, Errors: map[string]string{}}
	r := t.Resolver
	record := func(kind string, values []string, err error) {
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return
			}
			res.Errors[kind] = err.Error()
			return
		}
		sort.Strings(values)
		if len(values) > 0 {
			res.Records[kind] = values
		}
	}
	if target.Kind == "ip" {
		names, err := r.LookupAddr(ctx, target.Value)
		record("PTR", names, err)
	} else {
		ips, err := r.LookupIPAddr(ctx, target.Value)
		var v4, v6 []string
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				v4 = append(v4, ip.IP.String())
			} else {
				v6 = append(v6, ip.IP.String())
			}
		}
		record("A", v4, err)
		if err == nil {
			record("AAAA", v6, nil)
		}
		cname, err := r.LookupCNAME(ctx, target.Value)
		if err == nil && strings.TrimSuffix(cname, ".") != target.Value {
			record("CNAME", []string{strings.TrimSuffix(cname, ".")}, nil)
		}
		mx, err := r.LookupMX(ctx, target.Value)
		var mxs []string
		for _, m := range mx {
			mxs = append(mxs, fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(m.Host, ".")))
		}
		record("MX", mxs, err)
		ns, err := r.LookupNS(ctx, target.Value)
		var nss []string
		for _, n := range ns {
			nss = append(nss, strings.TrimSuffix(n.Host, "."))
		}
		record("NS", nss, err)
		txt, err := r.LookupTXT(ctx, target.Value)
		record("TXT", txt, err)
	}
	if len(res.Errors) == 0 {
		res.Errors = nil
	}
	if len(res.Records) == 0 {
		// An empty answer is only meaningful if the resolver works at all.
		if _, err := r.LookupHost(ctx, "example.com"); err != nil {
			return res, errors.New("The resolver did not answer for a known name either, so DNS may be unavailable; no result was recorded")
		}
	}
	if len(res.Records) == 0 && len(res.Errors) > 0 {
		return res, errors.New("Every DNS question failed")
	}
	return res, nil
}

// RDAPResult keeps a readable summary alongside the bounded raw response.
type RDAPResult struct {
	Source   string            `json:"source"`
	Summary  map[string]string `json:"summary"`
	Entities []string          `json:"entities,omitempty"`
	Raw      json.RawMessage   `json:"raw"`
}

func (t *Tools) RDAP(ctx context.Context, target Target) (RDAPResult, error) {
	path := "domain"
	value := target.Value
	if target.Kind == "ip" {
		path = "ip"
	} else {
		value = registrableGuess(value)
	}
	endpoint := strings.TrimRight(t.RDAPBase, "/") + "/" + path + "/" + url.PathEscape(value)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return RDAPResult{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Watchpost/1 (abuse investigation; passive RDAP)")
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return RDAPResult{}, fmt.Errorf("RDAP request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return RDAPResult{}, err
	}
	if len(body) > 1<<20 {
		return RDAPResult{}, errors.New("RDAP response larger than 1 MiB")
	}
	if resp.StatusCode == http.StatusNotFound {
		return RDAPResult{}, errors.New("No RDAP record found")
	}
	if resp.StatusCode != http.StatusOK {
		return RDAPResult{}, fmt.Errorf("RDAP server returned %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return RDAPResult{}, errors.New("RDAP response was not JSON")
	}
	return RDAPResult{Source: resp.Request.URL.String(), Summary: summarizeRDAP(doc), Entities: rdapEntities(doc), Raw: body}, nil
}

// registrableGuess trims subdomains for RDAP, which only knows registered
// names. It keeps the last three labels for common two-part suffixes.
func registrableGuess(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	two := labels[len(labels)-2] + "." + labels[len(labels)-1]
	switch two {
	case "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.mx", "co.za", "com.cn", "co.in":
		if len(labels) >= 3 {
			return strings.Join(labels[len(labels)-3:], ".")
		}
	}
	return two
}

func summarizeRDAP(doc map[string]any) map[string]string {
	out := map[string]string{}
	str := func(k string) string { s, _ := doc[k].(string); return s }
	for _, k := range []string{"ldhName", "handle", "name", "type", "country", "startAddress", "endAddress", "port43"} {
		if v := str(k); v != "" {
			out[k] = v
		}
	}
	if st, ok := doc["status"].([]any); ok {
		var s []string
		for _, v := range st {
			if x, ok := v.(string); ok {
				s = append(s, x)
			}
		}
		if len(s) > 0 {
			out["status"] = strings.Join(s, ", ")
		}
	}
	if evs, ok := doc["events"].([]any); ok {
		for _, e := range evs {
			m, _ := e.(map[string]any)
			action, _ := m["eventAction"].(string)
			date, _ := m["eventDate"].(string)
			if action != "" && date != "" {
				out["event: "+action] = date
			}
		}
	}
	if ns, ok := doc["nameservers"].([]any); ok {
		var names []string
		for _, n := range ns {
			m, _ := n.(map[string]any)
			if s, _ := m["ldhName"].(string); s != "" {
				names = append(names, strings.ToLower(s))
			}
		}
		if len(names) > 0 {
			out["nameservers"] = strings.Join(names, ", ")
		}
	}
	return out
}

// rdapEntities lists "role: name <email>" for registrar, abuse and similar contacts.
func rdapEntities(doc map[string]any) []string {
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 3 {
			return
		}
		list, _ := v.([]any)
		for _, item := range list {
			m, _ := item.(map[string]any)
			if m == nil {
				continue
			}
			var roles []string
			if rs, ok := m["roles"].([]any); ok {
				for _, r := range rs {
					if s, ok := r.(string); ok {
						roles = append(roles, s)
					}
				}
			}
			name, email := vcard(m["vcardArray"])
			if len(roles) > 0 && (name != "" || email != "") {
				line := strings.Join(roles, "/") + ": " + name
				if email != "" {
					line += " <" + email + ">"
				}
				out = append(out, strings.TrimSpace(line))
			}
			walk(m["entities"], depth+1)
			if len(out) >= 20 {
				return
			}
		}
	}
	walk(doc["entities"], 0)
	return out
}

func vcard(v any) (name, email string) {
	arr, _ := v.([]any)
	if len(arr) != 2 {
		return
	}
	props, _ := arr[1].([]any)
	for _, p := range props {
		f, _ := p.([]any)
		if len(f) < 4 {
			continue
		}
		key, _ := f[0].(string)
		val, _ := f[3].(string)
		switch key {
		case "fn":
			name = val
		case "email":
			email = val
		}
	}
	return
}

// RegistrableGuess is registrableGuess for other packages.
func RegistrableGuess(host string) string { return registrableGuess(host) }
