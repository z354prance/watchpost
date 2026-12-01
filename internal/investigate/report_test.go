package investigate

import (
	"encoding/json"
	"strings"
	"testing"
)

const sampleDomainRDAP = `{"objectClassName":"domain","ldhName":"EVIL-EXAMPLE.COM","entities":[
 {"objectClassName":"entity","roles":["registrar"],"publicIds":[{"type":"IANA Registrar ID","identifier":"1068"}],
  "vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","NameCheap, Inc."]]],
  "links":[{"rel":"about","href":"https://www.namecheap.com"}],
  "entities":[{"objectClassName":"entity","roles":["abuse"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text",""],
    ["tel",{"type":"voice"},"uri","tel:+1.6613102107"],["email",{},"text","abuse@namecheap.com"]]]}]},
 {"objectClassName":"entity","roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Redacted for Privacy"],["org",{},"text","Privacy service provided by Withheld for Privacy ehf"]]]},
 {"objectClassName":"entity","roles":["reseller"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Cheap Sites Ltd"],["email",{},"text","Help@CheapSites.example"]]]}
]}`

func TestDomainParties(t *testing.T) {
	ps := domainParties(RDAPResult{Source: "https://rdap.verisign.com/com/v1/domain/evil-example.com", Raw: json.RawMessage(sampleDomainRDAP)})
	if len(ps) != 3 {
		t.Fatalf("got %d parties: %+v", len(ps), ps)
	}
	reg := ps[0]
	if reg.Role != "registrar" || reg.Name != "NameCheap, Inc." || reg.IANAID != "1068" {
		t.Errorf("registrar = %+v", reg)
	}
	if len(reg.Emails) != 1 || reg.Emails[0] != "abuse@namecheap.com" || len(reg.Phones) != 1 || reg.Phones[0] != "+1.6613102107" {
		t.Errorf("registrar contacts = %v %v", reg.Emails, reg.Phones)
	}
	if reg.Source != "RDAP (rdap.verisign.com)" {
		t.Errorf("source = %q", reg.Source)
	}
	var registrant, reseller ReportParty
	for _, p := range ps {
		switch p.Role {
		case "registrant":
			registrant = p
		case "reseller":
			reseller = p
		}
	}
	if !registrant.Redacted || len(registrant.Emails) != 0 {
		t.Errorf("registrant should be redacted: %+v", registrant)
	}
	if reseller.Name != "Cheap Sites Ltd" || reseller.Emails[0] != "help@cheapsites.example" {
		t.Errorf("reseller = %+v", reseller)
	}
}

func TestReportHelpers(t *testing.T) {
	if got := asLabel("CLOUDFLARENET - Cloudflare, Inc., US"); got != "Cloudflare, Inc." {
		t.Errorf("asLabel = %q", got)
	}
	if got := asLabel("OVH, FR"); got != "OVH" {
		t.Errorf("asLabel = %q", got)
	}
	mx := sortedMX([]string{"20 alt1.aspmx.l.google.com", "10 aspmx.l.google.com", "30 mx.other.example."})
	if strings.Join(mx, ",") != "aspmx.l.google.com,alt1.aspmx.l.google.com,mx.other.example" {
		t.Errorf("sortedMX = %v", mx)
	}
	if matchSuffix("aspmx.l.google.com.", mailProviders) != "Google Workspace" {
		t.Error("google MX not recognised")
	}
	if matchSuffix("evil-example-com.mail.protection.outlook.com", mailProviders) != "Microsoft 365" {
		t.Error("Microsoft MX not recognised")
	}
	if matchSuffix("ns-123.awsdns-15.com", dnsProviders) != "Amazon Route 53" {
		t.Error("Route 53 not recognised")
	}
	if matchSuffix("d111111abcdef8.cloudfront.net", cdnCNAMEs) != "Amazon CloudFront" {
		t.Error("CloudFront not recognised")
	}
	if matchSuffix("notgoogle.com", mailProviders) != "" {
		t.Error("suffix match must respect label boundaries")
	}
}

func TestNetworkAbuseContact(t *testing.T) {
	doc := map[string]any{}
	_ = json.Unmarshal([]byte(`{"name":"EXAMPLE-NET","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example Hosting LLC"],["org",{},"text","Example Hosting LLC"]]],
	 "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","abuse@host.example"],["tel",{},"text","+1-555-0100"]]]}]}]}`), &doc)
	cs := rdapContacts(doc)
	var abuse []string
	for _, c := range cs {
		if c.hasRole("abuse") {
			abuse = append(abuse, c.Emails...)
		}
	}
	if len(cs) != 2 || len(abuse) != 1 || abuse[0] != "abuse@host.example" {
		t.Errorf("contacts = %+v", cs)
	}
}
