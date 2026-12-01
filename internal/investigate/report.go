package investigate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

// WhereToReport works out who to send an abuse report to for a domain: its
// registrar, the network hosting it (or the CDN in front of it), its email
// provider and its DNS provider, with the abuse contacts each publishes in
// RDAP. It is passive: DNS questions and RDAP/Team Cymru lookups only. It
// never visits the site, so it can't follow website redirects.

type ReportParty struct {
	Role     string   `json:"role"` // registrar, reseller, registrant, hosting, cdn, email, dns
	Name     string   `json:"name"`
	Emails   []string `json:"emails,omitempty"`
	Phones   []string `json:"phones,omitempty"`
	Links    []string `json:"links,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Note     string   `json:"note,omitempty"`
	Source   string   `json:"source,omitempty"`
	IANAID   string   `json:"iana_id,omitempty"`
	Redacted bool     `json:"redacted,omitempty"`
}

type ReportResult struct {
	Target      string        `json:"target"`
	Registrable string        `json:"registrable"`
	Parties     []ReportParty `json:"parties"`
	Unavailable []string      `json:"unavailable,omitempty"`
	Notes       []string      `json:"notes,omitempty"`
}

// CDNs and similar front ends. Hosting abuse reports go to them first; they
// can pass the report to the origin host or reveal it to the reporter.
var cdnASNs = map[string]string{
	"13335": "Cloudflare", "209242": "Cloudflare", "54113": "Fastly", "20940": "Akamai", "16625": "Akamai", "16702": "Akamai",
	"19551": "Imperva", "30148": "Sucuri", "60068": "CDN77", "202623": "Cloudflare", "8075": "Microsoft Azure Front Door",
}

var cdnCNAMEs = map[string]string{
	"cloudfront.net": "Amazon CloudFront", "akamaiedge.net": "Akamai", "edgekey.net": "Akamai", "akamaized.net": "Akamai",
	"fastly.net": "Fastly", "fastlylb.net": "Fastly", "cdn.cloudflare.net": "Cloudflare", "azureedge.net": "Microsoft Azure CDN",
	"azurefd.net": "Microsoft Azure Front Door", "b-cdn.net": "Bunny CDN", "incapdns.net": "Imperva", "sucuri.net": "Sucuri",
	"cdn77.org": "CDN77", "stackpathdns.com": "StackPath", "netlify.app": "Netlify", "vercel-dns.com": "Vercel",
}

// Mail providers recognised from MX host names.
var mailProviders = map[string]string{
	"google.com": "Google Workspace", "googlemail.com": "Google Workspace", "outlook.com": "Microsoft 365", "protection.outlook.com": "Microsoft 365",
	"zoho.com": "Zoho Mail", "zoho.eu": "Zoho Mail", "protonmail.ch": "Proton Mail", "pphosted.com": "Proofpoint", "mimecast.com": "Mimecast",
	"secureserver.net": "GoDaddy", "registrar-servers.com": "Namecheap", "mailgun.org": "Mailgun", "sendgrid.net": "SendGrid",
	"yandex.net": "Yandex", "mail.ru": "Mail.ru", "icloud.com": "iCloud Mail", "messagingengine.com": "Fastmail", "titan.email": "Titan",
}

// DNS providers recognised from nameserver names.
var dnsProviders = map[string]string{
	"cloudflare.com": "Cloudflare", "awsdns": "Amazon Route 53", "domaincontrol.com": "GoDaddy", "registrar-servers.com": "Namecheap",
	"googledomains.com": "Google", "google.com": "Google Cloud DNS", "azure-dns": "Microsoft Azure DNS", "dnsmadeeasy.com": "DNS Made Easy",
	"ultradns": "UltraDNS", "nsone.net": "NS1", "digitalocean.com": "DigitalOcean", "linode.com": "Akamai (Linode)", "hetzner.com": "Hetzner",
	"ovh.net": "OVHcloud", "name.com": "Name.com", "dynect.net": "Oracle Dyn", "hostgator.com": "HostGator", "bluehost.com": "Bluehost",
	"wixdns.net": "Wix", "squarespacedns.com": "Squarespace", "porkbun.com": "Porkbun", "epik.com": "Epik", "dnsowl.com": "NameSilo",
}

func matchSuffix(host string, table map[string]string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	best, bestLen := "", 0
	for k, v := range table {
		if (host == k || strings.HasSuffix(host, "."+k) || (!strings.Contains(k, ".") && strings.Contains(host, k))) && len(k) > bestLen {
			best, bestLen = v, len(k)
		}
	}
	return best
}

// WhereToReport looks up who to report a domain (or a URL's host) to.
func (t *Tools) WhereToReport(ctx context.Context, target Target) (ReportResult, error) {
	host := target.Value
	res := ReportResult{Target: host}
	if _, err := netip.ParseAddr(host); err == nil {
		return t.reportForIP(ctx, host, res)
	}
	domain, err := TargetFor("domain", host)
	if err != nil {
		return res, err
	}
	res.Registrable = registrableGuess(domain.Value)
	unavailable := func(what string, err error) {
		res.Unavailable = append(res.Unavailable, fmt.Sprintf("%s: %v", what, err))
	}

	var dnsRes DNSResult
	var rdapRes RDAPResult
	var dnsErr, rdapErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); dnsRes, dnsErr = t.DNS(ctx, domain) }()
	go func() { defer wg.Done(); rdapRes, rdapErr = t.RDAP(ctx, domain) }()
	wg.Wait()

	// Registrar, reseller and registrant from the domain's RDAP record.
	if rdapErr != nil {
		unavailable("Registration (RDAP)", rdapErr)
	} else {
		res.Parties = append(res.Parties, domainParties(rdapRes)...)
	}
	if dnsErr != nil {
		unavailable("DNS", dnsErr)
		if len(res.Parties) == 0 {
			return res, fmt.Errorf("Lookups were unavailable, so nothing was found: %s", strings.Join(res.Unavailable, "; "))
		}
		return res, nil
	}
	recs := dnsRes.Records

	// Hosting: the first address the name resolves to, its network and the
	// abuse contact in the IP's RDAP record. A CDN in front is flagged.
	cdn := ""
	for _, c := range recs["CNAME"] {
		if name := matchSuffix(c, cdnCNAMEs); name != "" {
			cdn = name
		}
	}
	ips := append(append([]string{}, recs["A"]...), recs["AAAA"]...)
	if len(ips) == 0 {
		res.Notes = append(res.Notes, "The name doesn't resolve to a web address, so there's no hosting provider to report to (it may already be down).")
	} else if p, err := t.networkParty(ctx, ips[0]); err != nil {
		unavailable("Hosting network for "+ips[0], err)
	} else {
		p.Role = "hosting"
		asn := strings.TrimPrefix(strings.SplitN(p.Detail, " ", 2)[0], "AS")
		if cdn == "" {
			cdn = cdnASNs[asn]
		}
		if cdn != "" {
			p.Role = "cdn"
			p.Name = fallback(cdn, p.Name)
			p.Note = cdn + " sits in front of the site, so this is not the real host. Report to " + cdn + ": it can forward the report to the hosting provider or tell you who it is."
		}
		if len(ips) > 1 {
			p.Detail += fmt.Sprintf(" · %d addresses in all", len(ips))
		}
		res.Parties = append(res.Parties, p)
	}

	// Email: the preferred mail server, its provider and network.
	if mx := sortedMX(recs["MX"]); len(mx) == 0 {
		res.Notes = append(res.Notes, "No mail servers (MX) are published for the name.")
	} else {
		host := mx[0]
		p := ReportParty{Role: "email", Name: matchSuffix(host, mailProviders), Detail: "Mail server " + host, Source: "DNS (MX)"}
		if hostT, err := TargetFor("domain", host); err == nil {
			if d, err := t.DNS(ctx, hostT); err == nil && len(d.Records["A"]) > 0 {
				if np, err := t.networkParty(ctx, d.Records["A"][0]); err == nil {
					if p.Name == "" {
						p.Name = np.Name
					}
					p.Emails, p.Phones, p.Links = np.Emails, np.Phones, np.Links
					p.Detail += " · " + np.Detail
					p.Source = "DNS (MX), then RDAP and Team Cymru for " + d.Records["A"][0]
				} else {
					unavailable("Mail server network", err)
				}
			}
		}
		if p.Name == "" {
			p.Name = RegistrableGuess(host)
		}
		res.Parties = append(res.Parties, p)
	}

	// DNS provider from the nameservers.
	if ns := recs["NS"]; len(ns) > 0 {
		sorted := append([]string{}, ns...)
		sort.Strings(sorted)
		name := matchSuffix(sorted[0], dnsProviders)
		if name == "" {
			name = RegistrableGuess(strings.TrimSuffix(sorted[0], "."))
		}
		res.Parties = append(res.Parties, ReportParty{Role: "dns", Name: name, Detail: "Nameservers " + strings.Join(firstN(sorted, 4), ", "), Source: "DNS (NS)"})
	}
	return res, nil
}

func (t *Tools) reportForIP(ctx context.Context, ip string, res ReportResult) (ReportResult, error) {
	p, err := t.networkParty(ctx, ip)
	if err != nil {
		return res, fmt.Errorf("Network lookup for %s was unavailable: %v", ip, err)
	}
	p.Role = "hosting"
	if cdn := cdnASNs[strings.TrimPrefix(strings.SplitN(p.Detail, " ", 2)[0], "AS")]; cdn != "" {
		p.Role, p.Name = "cdn", cdn
		p.Note = cdn + " operates this address on behalf of its customers. Report to " + cdn + "."
	}
	res.Parties = append(res.Parties, p)
	return res, nil
}

// networkParty describes the network behind an IP: its name and the abuse
// contacts in the IP's RDAP record, plus the AS from Team Cymru.
func (t *Tools) networkParty(ctx context.Context, ip string) (ReportParty, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !IsPublic(addr.Unmap()) {
		return ReportParty{}, fmt.Errorf("%s is not a public address", ip)
	}
	ipT := Target{Kind: "ip", Value: addr.Unmap().String()}
	var rd RDAPResult
	var nc NetworkContext
	var rdErr, ncErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); rd, rdErr = t.RDAP(ctx, ipT) }()
	go func() { defer wg.Done(); nc, ncErr = t.Network(ctx, ipT.Value) }()
	wg.Wait()
	if rdErr != nil && ncErr != nil {
		return ReportParty{}, rdErr
	}
	p := ReportParty{Detail: "IP " + ipT.Value}
	var sources []string
	if ncErr == nil && len(nc.Mappings) > 0 {
		m := nc.Mappings[0]
		p.Detail = "AS" + strings.TrimPrefix(m.ASN, "AS") + " " + asLabel(m.ASName) + " · IP " + ipT.Value
		p.Name = asLabel(m.ASName)
		sources = append(sources, "Team Cymru")
	}
	if rdErr == nil {
		var doc map[string]any
		if json.Unmarshal(rd.Raw, &doc) == nil {
			if n, _ := doc["name"].(string); n != "" && p.Name == "" {
				p.Name = n
			}
			for _, c := range rdapContacts(doc) {
				if c.hasRole("abuse") {
					p.Emails = appendUnique(p.Emails, c.Emails...)
					p.Phones = appendUnique(p.Phones, c.Phones...)
				}
				if c.hasRole("registrant") && c.Org != "" && (p.Name == "" || strings.EqualFold(p.Name, fmt.Sprint(doc["name"]))) {
					p.Name = c.Org
				}
			}
		}
		sources = append(sources, "RDAP for "+ipT.Value)
	}
	p.Source = strings.Join(sources, " and ")
	if len(p.Emails) == 0 && rdErr == nil {
		p.Note = "The network's RDAP record lists no abuse email."
	}
	return p, nil
}

// domainParties reads the registrar (with its nested abuse contact),
// reseller and registrant from a domain's RDAP record.
func domainParties(rd RDAPResult) []ReportParty {
	var doc map[string]any
	if json.Unmarshal(rd.Raw, &doc) != nil {
		return nil
	}
	src := "RDAP (" + hostOnly(rd.Source) + ")"
	var out []ReportParty
	for _, c := range rdapContacts(doc) {
		switch {
		case c.hasRole("registrar") && c.Depth == 0:
			p := ReportParty{Role: "registrar", Name: fallback(c.Org, c.Name), IANAID: c.IANAID, Source: src}
			for _, sub := range c.Children {
				if sub.hasRole("abuse") {
					p.Emails = appendUnique(p.Emails, sub.Emails...)
					p.Phones = appendUnique(p.Phones, sub.Phones...)
				}
			}
			p.Links = c.Links
			if p.IANAID != "" {
				p.Detail = "IANA ID " + p.IANAID
			}
			if len(p.Emails) == 0 {
				p.Emails = c.Emails
			}
			out = append([]ReportParty{p}, out...)
		case c.hasRole("reseller") && c.Depth == 0:
			out = append(out, ReportParty{Role: "reseller", Name: fallback(c.Org, c.Name), Emails: c.Emails, Phones: c.Phones, Source: src,
				Note: "The domain was sold through this reseller, who manages the customer relationship."})
		case c.hasRole("registrant") && c.Depth == 0:
			p := ReportParty{Role: "registrant", Name: fallback(c.Org, c.Name), Emails: c.Emails, Source: src}
			if redacted(p.Name) || p.Name == "" {
				p.Redacted, p.Name = true, "Redacted for privacy"
				p.Emails = nil
				p.Note = "Registrant details aren't public. Ask the registrar for disclosure if you have a legitimate need."
			}
			out = append(out, p)
		}
	}
	return out
}

type rdapContact struct {
	Roles    []string
	Name     string
	Org      string
	Emails   []string
	Phones   []string
	Links    []string
	IANAID   string
	Depth    int
	Children []rdapContact
}

func (c rdapContact) hasRole(r string) bool {
	for _, x := range c.Roles {
		if strings.EqualFold(x, r) {
			return true
		}
	}
	return false
}

// rdapContacts flattens the entity tree, keeping each entity's children.
func rdapContacts(doc map[string]any) []rdapContact {
	var walk func(v any, depth int) []rdapContact
	count := 0
	walk = func(v any, depth int) []rdapContact {
		list, _ := v.([]any)
		var out []rdapContact
		for _, item := range list {
			m, _ := item.(map[string]any)
			if m == nil || depth > 3 || count > 60 {
				continue
			}
			count++
			c := rdapContact{Depth: depth}
			for _, r := range asList(m["roles"]) {
				if s, ok := r.(string); ok {
					c.Roles = append(c.Roles, s)
				}
			}
			c.Name, c.Org, c.Emails, c.Phones = vcardFull(m["vcardArray"])
			for _, id := range asList(m["publicIds"]) {
				if pm, ok := id.(map[string]any); ok && strings.Contains(strings.ToLower(fmt.Sprint(pm["type"])), "iana") {
					c.IANAID = fmt.Sprint(pm["identifier"])
				}
			}
			for _, l := range asList(m["links"]) {
				if lm, ok := l.(map[string]any); ok {
					if href, _ := lm["href"].(string); strings.HasPrefix(href, "https://") && fmt.Sprint(lm["rel"]) == "about" {
						c.Links = append(c.Links, href)
					}
				}
			}
			c.Children = walk(m["entities"], depth+1)
			out = append(out, c)
			out = append(out, c.Children...)
		}
		return out
	}
	return walk(doc["entities"], 0)
}

func vcardFull(v any) (name, org string, emails, phones []string) {
	arr, _ := v.([]any)
	if len(arr) != 2 {
		return
	}
	for _, p := range asList(arr[1]) {
		f, _ := p.([]any)
		if len(f) < 4 {
			continue
		}
		key, _ := f[0].(string)
		val := ""
		switch x := f[3].(type) {
		case string:
			val = x
		case []any:
			if len(x) > 0 {
				val, _ = x[0].(string)
			}
		}
		val = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(val, "mailto:"), "tel:"))
		if val == "" {
			continue
		}
		switch key {
		case "fn":
			name = val
		case "org":
			org = val
		case "email":
			emails = appendUnique(emails, strings.ToLower(val))
		case "tel":
			phones = appendUnique(phones, val)
		}
	}
	return
}

func asList(v any) []any { l, _ := v.([]any); return l }

func appendUnique(list []string, vals ...string) []string {
	for _, v := range vals {
		dup := v == ""
		for _, x := range list {
			if strings.EqualFold(x, v) {
				dup = true
			}
		}
		if !dup {
			list = append(list, v)
		}
	}
	return list
}

func redacted(s string) bool {
	s = strings.ToLower(s)
	for _, w := range []string{"redacted", "privacy", "withheld", "not disclosed", "data protected", "proxy", "whoisguard", "domains by proxy", "contact privacy"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

func asLabel(s string) string {
	// Team Cymru names look like "CLOUDFLARENET - Cloudflare, Inc., US".
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ", "); i > 0 && len(s)-i <= 4 {
		s = s[:i]
	}
	if _, after, ok := strings.Cut(s, " - "); ok && after != "" {
		return after
	}
	return s
}

func sortedMX(mx []string) []string {
	// Records look like "10 mx1.example.com." — lowest preference first.
	type rec struct {
		pref int
		host string
	}
	var rs []rec
	for _, m := range mx {
		var r rec
		if _, err := fmt.Sscanf(m, "%d %s", &r.pref, &r.host); err == nil {
			rs = append(rs, rec{r.pref, strings.TrimSuffix(r.host, ".")})
		} else if f := strings.Fields(m); len(f) > 0 {
			rs = append(rs, rec{99, strings.TrimSuffix(f[len(f)-1], ".")})
		}
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].pref < rs[j].pref })
	var out []string
	for _, r := range rs {
		if r.host != "" {
			out = append(out, r.host)
		}
	}
	return out
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func fallback(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func hostOnly(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.Index(u, "/"); i > 0 {
		return u[:i]
	}
	return u
}
