package investigate

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A tiny DNS server for tests: answers from a table keyed by "TYPE name".
type fakeDNS map[string][]string

const (
	tA     = 1
	tNS    = 2
	tCNAME = 5
	tMX    = 15
	tTXT   = 16
	tAAAA  = 28
)

var typeNames = map[uint16]string{tA: "A", tNS: "NS", tCNAME: "CNAME", tMX: "MX", tTXT: "TXT", tAAAA: "AAAA"}

func encName(n string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func (f fakeDNS) answer(q []byte) []byte {
	// Parse the question name and type.
	i := 12
	var labels []string
	for q[i] != 0 {
		l := int(q[i])
		labels = append(labels, string(q[i+1:i+1+l]))
		i += l + 1
	}
	qEnd := i + 5
	qtype := binary.BigEndian.Uint16(q[i+1:])
	name := strings.ToLower(strings.Join(labels, "."))
	vals, ok := f[typeNames[qtype]+" "+name]
	// CNAME chase for address questions.
	var rrs [][]byte
	rr := func(t uint16, owner string, rdata []byte) {
		b := encName(owner)
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = binary.BigEndian.AppendUint32(b, 60)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
		rrs = append(rrs, append(b, rdata...))
	}
	if !ok && (qtype == tA || qtype == tAAAA) {
		if c, has := f["CNAME "+name]; has {
			rr(tCNAME, name, encName(c[0]))
			name = c[0]
			vals, ok = f[typeNames[qtype]+" "+name]
		}
	}
	for _, v := range vals {
		switch qtype {
		case tA, tAAAA:
			ip := net.ParseIP(v)
			if qtype == tA {
				rr(tA, name, ip.To4())
			} else {
				rr(tAAAA, name, ip.To16())
			}
		case tNS, tCNAME:
			rr(qtype, name, encName(v))
		case tMX:
			parts := strings.Fields(v)
			var pref uint16
			if parts[0] == "20" {
				pref = 20
			} else {
				pref = 10
			}
			rr(tMX, name, append(binary.BigEndian.AppendUint16(nil, pref), encName(parts[1])...))
		case tTXT:
			rr(tTXT, name, append([]byte{byte(len(v))}, v...))
		}
	}
	h := make([]byte, 12)
	copy(h, q[:2])
	flags := uint16(0x8180)
	known := false
	for k := range f {
		if strings.HasSuffix(k, " "+name) {
			known = true
		}
	}
	if !known && len(rrs) == 0 {
		flags |= 3 // NXDOMAIN
	}
	binary.BigEndian.PutUint16(h[2:], flags)
	binary.BigEndian.PutUint16(h[4:], 1)
	binary.BigEndian.PutUint16(h[6:], uint16(len(rrs)))
	out := append(h, q[12:qEnd]...)
	for _, r := range rrs {
		out = append(out, r...)
	}
	return out
}

func (f fakeDNS) start(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte{}, buf[:n]...)
			pc.WriteTo(f.answer(q), addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestWhereToReportFlow(t *testing.T) {
	dns := fakeDNS{
		"A shop.evil-example.com":               {"104.16.10.10"},
		"NS shop.evil-example.com":              {"ana.ns.cloudflare.com", "bob.ns.cloudflare.com"},
		"MX shop.evil-example.com":              {"20 alt1.aspmx.l.google.com", "10 aspmx.l.google.com"},
		"A aspmx.l.google.com":                  {"142.250.1.27"},
		"CNAME cdn.evil-example.com":            {"d1234.cloudfront.net"},
		"A d1234.cloudfront.net":                {"13.32.1.1"},
		"TXT 10.10.16.104.origin.asn.cymru.com": {"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"},
		"TXT as13335.asn.cymru.com":             {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
		"TXT 27.1.250.142.origin.asn.cymru.com": {"15169 | 142.250.0.0/15 | US | arin | 2012-05-24"},
		"TXT as15169.asn.cymru.com":             {"15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"},
		"TXT 1.1.32.13.origin.asn.cymru.com":    {"16509 | 13.32.0.0/15 | US | arin | 2016-01-01"},
		"TXT as16509.asn.cymru.com":             {"16509 | US | arin | 2005-09-29 | AMAZON-02 - Amazon.com, Inc., US"},
	}
	addr := dns.start(t)
	rdap := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/domain/"):
			w.Write([]byte(sampleDomainRDAP))
		case r.URL.Path == "/ip/104.16.10.10":
			w.Write([]byte(`{"name":"CLOUDFLARENET","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","abuse@cloudflare.com"]]]}]}`))
		case r.URL.Path == "/ip/142.250.1.27":
			w.Write([]byte(`{"name":"GOOGLE","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","network-abuse@google.com"]]]}]}`))
		case r.URL.Path == "/ip/13.32.1.1":
			w.Write([]byte(`{"name":"AT-88-Z","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","trustandsafety@support.aws.com"]]]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer rdap.Close()
	tools := &Tools{
		Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp", addr)
		}},
		HTTP:     rdap.Client(),
		RDAPBase: rdap.URL,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	target, err := TargetFor("domain", "hxxps://shop[.]evil-example[.]com/login")
	if err != nil {
		t.Fatal(err)
	}
	res, err := tools.WhereToReport(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]ReportParty{}
	for _, p := range res.Parties {
		roles[p.Role] = p
	}
	if p := roles["registrar"]; p.Name != "NameCheap, Inc." || len(p.Emails) == 0 || p.Emails[0] != "abuse@namecheap.com" {
		t.Errorf("registrar = %+v (all: %+v, unavailable %v)", p, res.Parties, res.Unavailable)
	}
	if p, ok := roles["cdn"]; !ok || p.Name != "Cloudflare" || len(p.Emails) == 0 || p.Emails[0] != "abuse@cloudflare.com" || !strings.Contains(p.Note, "not the real host") {
		t.Errorf("cdn = %+v", p)
	}
	if _, ok := roles["hosting"]; ok {
		t.Error("a CDN-fronted site must not be reported as the host")
	}
	if p := roles["email"]; p.Name != "Google Workspace" || !strings.Contains(p.Detail, "aspmx.l.google.com") || len(p.Emails) == 0 || p.Emails[0] != "network-abuse@google.com" {
		t.Errorf("email = %+v", p)
	}
	if p := roles["dns"]; p.Name != "Cloudflare" {
		t.Errorf("dns = %+v", p)
	}
	if res.Registrable != "evil-example.com" {
		t.Errorf("registrable = %q", res.Registrable)
	}

	// CloudFront is recognised from the CNAME even though its ASN is Amazon's.
	target, _ = TargetFor("domain", "cdn.evil-example[.]com")
	res, _ = tools.WhereToReport(ctx, target)
	found := false
	for _, p := range res.Parties {
		if p.Role == "cdn" && p.Name == "Amazon CloudFront" && len(p.Emails) > 0 && p.Emails[0] == "trustandsafety@support.aws.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("CloudFront not flagged: %+v %v", res.Parties, res.Unavailable)
	}

	// An IP goes straight to its network.
	target, _ = TargetFor("domain", "142[.]250[.]1[.]27")
	res, _ = tools.WhereToReport(ctx, target)
	if len(res.Parties) != 1 || res.Parties[0].Role != "hosting" || res.Parties[0].Name != "Google LLC" {
		t.Errorf("ip result = %+v %v", res.Parties, res.Unavailable)
	}
}
