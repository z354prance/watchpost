package investigate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// NetworkContext is what Team Cymru's IP-to-ASN DNS service reports for an
// address. It describes routing, not who operates a service.
type NetworkContext struct {
	IP       string          `json:"ip"`
	Mappings []NetworkOrigin `json:"mappings"`
	Raw      []string        `json:"raw"`
	Note     string          `json:"note"`
}

type NetworkOrigin struct {
	ASN       string `json:"asn"`
	Prefix    string `json:"prefix"`
	Country   string `json:"country"`
	Registry  string `json:"registry"`
	Allocated string `json:"allocated"`
	ASName    string `json:"as_name,omitempty"`
}

// reverseName turns an address into its Team Cymru / DNSBL query label.
func reverseName(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	var parts []string
	for i := len(b) - 1; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", b[i]&0x0f), fmt.Sprintf("%x", b[i]>>4))
	}
	return strings.Join(parts, ".")
}

func publicIP(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", raw)
	}
	addr = addr.Unmap()
	if !IsPublic(addr) {
		return netip.Addr{}, errors.New("Only public IP addresses can be looked up")
	}
	return addr, nil
}

func (t *Tools) Network(ctx context.Context, raw string) (NetworkContext, error) {
	addr, err := publicIP(raw)
	if err != nil {
		return NetworkContext{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	zone := "origin.asn.cymru.com"
	if addr.Is6() {
		zone = "origin6.asn.cymru.com"
	}
	txt, err := t.Resolver.LookupTXT(ctx, reverseName(addr)+"."+zone)
	out := NetworkContext{IP: addr.String(), Note: "Routing data reported by Team Cymru. It shows which networks announce this address, not who operates the service, and the registry country is not geolocation."}
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			// Only trust "no route" if a well-known routed address still answers.
			if _, cerr := t.Resolver.LookupTXT(ctx, "1.1.1.1."+"origin.asn.cymru.com"); cerr != nil {
				return out, errors.New("Team Cymru did not answer for a known routed address either, so the resolver may be blocked; no result was recorded")
			}
			out.Note = "Team Cymru reported no announced route for this address. That does not mean it is safe or unused."
			return out, nil
		}
		return out, fmt.Errorf("Team Cymru lookup failed: %w", err)
	}
	for _, line := range txt {
		if len(out.Raw) >= 10 {
			break
		}
		out.Raw = append(out.Raw, bounded(line, 300))
		origin, ok := parseOrigin(line)
		if !ok {
			continue
		}
		for _, asn := range strings.Fields(origin.ASN) {
			o := origin
			o.ASN = asn
			if names, err := t.Resolver.LookupTXT(ctx, "AS"+asn+".asn.cymru.com"); err == nil && len(names) > 0 {
				f := strings.Split(names[0], "|")
				if len(f) >= 5 {
					o.ASName = bounded(strings.TrimSpace(f[4]), 200)
				}
			}
			out.Mappings = append(out.Mappings, o)
		}
	}
	return out, nil
}

// parseOrigin reads "ASN | prefix | CC | registry | allocated".
func parseOrigin(line string) (NetworkOrigin, bool) {
	f := strings.Split(line, "|")
	if len(f) < 5 {
		return NetworkOrigin{}, false
	}
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	if _, err := netip.ParsePrefix(f[1]); err != nil || f[0] == "" {
		return NetworkOrigin{}, false
	}
	for _, asn := range strings.Fields(f[0]) {
		for _, r := range asn {
			if r < '0' || r > '9' {
				return NetworkOrigin{}, false
			}
		}
	}
	return NetworkOrigin{ASN: f[0], Prefix: f[1], Country: bounded(f[2], 8), Registry: bounded(f[3], 20), Allocated: bounded(f[4], 20)}, true
}

func bounded(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Reputation is a SpamCop Blocking List observation for a public IPv4
// address. A listing means SpamCop users reported email from it; absence does
// not mean the address is safe.
type Reputation struct {
	IP       string `json:"ip"`
	Listed   bool   `json:"listed"`
	Answer   string `json:"answer,omitempty"`
	Source   string `json:"source"`
	Controls string `json:"controls"`
	Note     string `json:"note"`
}

const spamcopZone = "bl.spamcop.net"

func (t *Tools) Reputation(ctx context.Context, raw string) (Reputation, error) {
	addr, err := publicIP(raw)
	if err != nil {
		return Reputation{}, err
	}
	if !addr.Is4() {
		return Reputation{}, errors.New("The SpamCop list only covers IPv4 addresses")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out := Reputation{IP: addr.String(), Source: "SpamCop Blocking List (" + spamcopZone + ")"}

	// Positive and negative controls first: if the resolver cannot reach the
	// list or rewrites answers, the target query would be meaningless.
	pos, err := t.Resolver.LookupHost(ctx, "2.0.0.127."+spamcopZone)
	if err != nil || !contains(pos, "127.0.0.2") {
		return out, errors.New("The list's test entry did not answer as expected; the resolver may be blocked from querying SpamCop, so no result was recorded")
	}
	if neg, err := t.Resolver.LookupHost(ctx, "1.0.0.127."+spamcopZone); err == nil && len(neg) > 0 {
		return out, errors.New("The resolver answered for an address that is never listed; results from it cannot be trusted")
	}
	out.Controls = "Test entries answered as expected."

	answers, err := t.Resolver.LookupHost(ctx, reverseName(addr)+"."+spamcopZone)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			out.Note = "Not listed at the time of the query. That does not mean the address is safe."
			return out, nil
		}
		return out, fmt.Errorf("query failed: %w", err)
	}
	if contains(answers, "127.0.0.2") {
		out.Listed = true
		out.Answer = "127.0.0.2"
		out.Note = "Listed: SpamCop users reported email from this address recently. This is an email-reporting signal, not proof of abuse or identity."
		return out, nil
	}
	return out, fmt.Errorf("unexpected answer %v; treated as unavailable, not clean", answers)
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
