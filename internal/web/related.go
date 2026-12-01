package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Related is a suggested link between cases, with the evidence behind it.
// Suggestions are leads to review, not conclusions.
type Related struct {
	Ref     string
	Title   string
	Status  string
	Reasons []string
}

// commonHosts are too widespread to suggest a connection on their own.
var commonHosts = map[string]bool{"google.com": true, "www.google.com": true, "microsoft.com": true, "outlook.com": true, "office.com": true,
	"gmail.com": true, "yahoo.com": true, "apple.com": true, "facebook.com": true, "twitter.com": true, "x.com": true, "linkedin.com": true,
	"youtube.com": true, "instagram.com": true, "amazon.com": true, "w3.org": true, "www.w3.org": true, "schemas.microsoft.com": true,
	"aka.ms": true, "bit.ly": true, "t.co": true, "goo.gl": true, "cloudflare.com": true, "googleapis.com": true, "gstatic.com": true}

func (a *App) relatedCases(ctx context.Context, c *Case, u *User) []Related {
	found := map[int64]*Related{}
	order := []int64{}
	add := func(id int64, ref, title, status, reason string) {
		r, ok := found[id]
		if !ok {
			r = &Related{Ref: ref, Title: title, Status: status}
			found[id] = r
			order = append(order, id)
		}
		for _, x := range r.Reasons {
			if x == reason {
				return
			}
		}
		if len(r.Reasons) < 6 {
			r.Reasons = append(r.Reasons, reason)
		}
	}
	exclude := `AND o.id<>$1 AND NOT EXISTS(SELECT 1 FROM case_links l WHERE l.case_id=$1 AND l.other_id=o.id)
		AND NOT EXISTS(SELECT 1 FROM related_dismissals d WHERE d.case_id=$1 AND d.other_id=o.id AND d.user_id=$2)`
	q := func(sql, reason string, args ...any) {
		rows, err := a.db().QueryContext(ctx, sql, append([]any{c.ID, u.ID}, args...)...)
		if err != nil {
			a.log.Printf("related: %v", err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var ref, title, status, detail string
			rows.Scan(&id, &ref, &title, &status, &detail)
			add(id, ref, title, status, fmt.Sprintf(reason, detail))
		}
	}
	// Same target.
	if c.Target != "" {
		q(`SELECT o.id, o.ref, o.title, o.status, o.target FROM cases o WHERE lower(o.target)=lower($3) `+exclude+` LIMIT 10`, "Same target: %s", c.Target)
	}
	// Identical file (evidence, email or correspondence) by SHA-256.
	q(`SELECT DISTINCT o.id, o.ref, o.title, o.status, f2.name FROM files f JOIN files f2 ON f2.sha256=f.sha256 AND f2.case_id<>f.case_id
		JOIN cases o ON o.id=f2.case_id WHERE f.case_id=$1 `+exclude+` LIMIT 20`, "Identical file: %s")
	// Email attachments with the same complete SHA-256, and uncommon link hosts.
	hashes, hosts := a.emailIndicators(ctx, c.ID)
	if len(hashes) > 0 {
		q(`SELECT DISTINCT o.id, o.ref, o.title, o.status, x->>'name' FROM email_analyses e, jsonb_array_elements(COALESCE(e.result->'attachments','[]')) x
			JOIN cases o ON true WHERE o.id=e.case_id AND x->>'sha256' = ANY($3) `+exclude+` LIMIT 20`, "Same email attachment: %s", pqArray(hashes))
	}
	if len(hosts) > 0 {
		q(`SELECT DISTINCT o.id, o.ref, o.title, o.status, x->>'host' FROM email_analyses e, jsonb_array_elements(COALESCE(e.result->'links','[]')) x
			JOIN cases o ON true WHERE o.id=e.case_id AND x->>'host' = ANY($3) `+exclude+` LIMIT 20`, "Same link host in an email: %s", pqArray(hosts))
	}
	// Target appears in another case's lookups (for example an IP that a domain resolved to).
	if t, err := investigate.TargetFor(c.Kind, c.Target); err == nil {
		q(`SELECT DISTINCT o.id, o.ref, o.title, o.status, l.target FROM lookups l JOIN cases o ON o.id=l.case_id
			WHERE l.kind='dns' AND l.status='done' AND l.result::text LIKE '%"' || $3 || '"%' `+exclude+` LIMIT 10`, "Appears in DNS results for %s", t.Value)
		// And the other way: addresses this case resolved to are another case's target.
		if t.Kind == "domain" {
			ips := a.resolvedIPs(ctx, c.ID)
			if len(ips) > 0 {
				q(`SELECT o.id, o.ref, o.title, o.status, o.target FROM cases o WHERE o.kind='ip' AND o.target = ANY($3) `+exclude+` LIMIT 10`, "Resolves to %s", pqArray(ips))
			}
		}
	}
	// Same sender domain in analysed emails.
	var out []Related
	for _, id := range order {
		out = append(out, *found[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Reasons) > len(out[j].Reasons) })
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

func (a *App) emailIndicators(ctx context.Context, caseID int64) (hashes, hosts []string) {
	rows, err := a.db().QueryContext(ctx, `SELECT result FROM email_analyses WHERE case_id=$1`, caseID)
	if err != nil {
		return
	}
	defer rows.Close()
	seenH, seenL := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var raw []byte
		rows.Scan(&raw)
		var r investigate.EmailAnalysis
		json.Unmarshal(raw, &r)
		for _, at := range r.Attachments {
			if len(at.SHA256) == 64 && at.Size > 0 && !seenH[at.SHA256] {
				seenH[at.SHA256] = true
				hashes = append(hashes, at.SHA256)
			}
		}
		for _, l := range r.Links {
			h := strings.TrimPrefix(l.Host, "www.")
			if h != "" && !commonHosts[l.Host] && !commonHosts[h] && !seenL[l.Host] {
				seenL[l.Host] = true
				hosts = append(hosts, l.Host)
			}
		}
	}
	return
}

func (a *App) resolvedIPs(ctx context.Context, caseID int64) []string {
	rows, err := a.db().QueryContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='dns' AND status='done' ORDER BY started_at DESC LIMIT 5`, caseID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var raw []byte
		rows.Scan(&raw)
		var r investigate.DNSResult
		json.Unmarshal(raw, &r)
		for _, k := range []string{"A", "AAAA"} {
			for _, ip := range r.Records[k] {
				if addr, err := netip.ParseAddr(ip); err == nil && investigate.IsPublic(addr) && !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// pqArray formats a text[] literal for lib/pq.
func pqArray(vals []string) string {
	q := make([]string, len(vals))
	for i, v := range vals {
		q[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
	}
	return "{" + strings.Join(q, ",") + "}"
}

func (a *App) relatedAction(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	other, err := a.loadCase(r.Context(), r.FormValue("ref"), nil)
	if err != nil || other.ID == c.ID {
		a.fail(w, errNotFound)
		return
	}
	if r.FormValue("action") == "dismiss" {
		a.db().ExecContext(r.Context(), `INSERT INTO related_dismissals (case_id, other_id, user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, c.ID, other.ID, u.ID)
		flash(w, "Suggestion hidden for you.")
		http.Redirect(w, r, caseURL(c, "")+"#related", http.StatusSeeOther)
		return
	}
	r.Form.Set("note", clip(r.FormValue("reason"), 300))
	a.linkAdd(w, r, u)
}

// Subdomains ----------------------------------------------------------------

type Subdomain struct {
	ID   int64
	Name string
	Note string
	By   string
}

func (a *App) subdomains(ctx context.Context, caseID int64) []Subdomain {
	rows, err := a.db().QueryContext(ctx, `SELECT s.id, s.name, s.note, `+who("u")+` FROM case_subdomains s LEFT JOIN users u ON u.id=s.added_by WHERE s.case_id=$1 ORDER BY s.name`, caseID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Subdomain
	for rows.Next() {
		var s Subdomain
		rows.Scan(&s.ID, &s.Name, &s.Note, &s.By)
		out = append(out, s)
	}
	return out
}

func (a *App) subdomainAdd(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	dest := caseURL(c, "investigation") + "#subdomains"
	if c.Kind != "domain" {
		flashErr(w, "Subdomains are tracked on domain cases.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	added := 0
	for _, raw := range strings.FieldsFunc(investigate.Refang(r.FormValue("names")), func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		t, err := investigate.TargetFor("domain", raw)
		if err != nil || t.Kind != "domain" || (t.Value != c.Target && !strings.HasSuffix(t.Value, "."+c.Target)) {
			flashErr(w, fmt.Sprintf("%q is not a subdomain of %s.", raw, c.Target))
			continue
		}
		res, _ := a.db().ExecContext(r.Context(), `INSERT INTO case_subdomains (case_id, name, note, added_by) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			c.ID, t.Value, clip(r.FormValue("note"), 300), u.ID)
		if n, _ := res.RowsAffected(); n > 0 {
			added++
			a.event(r.Context(), c.ID, u.ID, "subdomain added", t.Value)
		}
	}
	if added > 0 {
		flash(w, fmt.Sprintf("Added %d subdomain(s).", added))
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (a *App) subdomainRemove(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var name string
	if a.db().QueryRowContext(r.Context(), `DELETE FROM case_subdomains WHERE id=$1 AND case_id=$2 RETURNING name`, formID(r.PathValue("id")), c.ID).Scan(&name) == nil {
		a.event(r.Context(), c.ID, u.ID, "subdomain removed", name+" (earlier lookups kept)")
	}
	http.Redirect(w, r, caseURL(c, "investigation")+"#subdomains", http.StatusSeeOther)
}

// External tools ------------------------------------------------------------

type ToolLink struct {
	Name, URL, What string
}

// externalTools are links to outside services. Opening one sends the target
// to that service, so they are links the investigator chooses to follow.
func externalTools(t investigate.Target) []ToolLink {
	v := url.QueryEscape(t.Value)
	p := url.PathEscape(t.Value)
	if t.Kind == "ip" {
		return []ToolLink{
			{"VirusTotal", "https://www.virustotal.com/gui/ip-address/" + p, "Reputation and related files"},
			{"AbuseIPDB", "https://www.abuseipdb.com/check/" + p, "Abuse reports"},
			{"Shodan", "https://www.shodan.io/host/" + p, "Open ports and services"},
			{"urlscan.io", "https://urlscan.io/search/#ip:" + v, "Past page scans on this IP"},
			{"GreyNoise", "https://viz.greynoise.io/ip/" + p, "Internet scanning activity"},
			{"Spamhaus", "https://check.spamhaus.org/results/?query=" + v, "Blocklist status"},
			{"bgp.he.net", "https://bgp.he.net/ip/" + p, "Routing and network"},
		}
	}
	return []ToolLink{
		{"VirusTotal", "https://www.virustotal.com/gui/domain/" + p, "Reputation and detections"},
		{"urlscan.io", "https://urlscan.io/search/#domain:" + v, "Past page scans"},
		{"crt.sh", "https://crt.sh/?q=" + v, "Certificate transparency"},
		{"ICANN Lookup", "https://lookup.icann.org/en/lookup?name=" + v, "Registration data"},
		{"Google Safe Browsing", "https://transparencyreport.google.com/safe-browsing/search?url=" + v, "Safe Browsing status"},
		{"URLhaus", "https://urlhaus.abuse.ch/browse.php?search=" + v, "Malware URLs"},
		{"SecurityTrails", "https://securitytrails.com/domain/" + p + "/dns", "DNS history"},
		{"Wayback Machine", "https://web.archive.org/web/*/" + p, "Archived copies"},
	}
}

// Lookup pinning --------------------------------------------------------------

func (a *App) lookupPin(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var pinned bool
	var kind, target string
	if a.db().QueryRowContext(r.Context(), `UPDATE lookups SET pinned = NOT pinned WHERE id=$1 AND case_id=$2 AND status='done' RETURNING pinned, kind, target`,
		formID(r.PathValue("id")), c.ID).Scan(&pinned, &kind, &target) == nil {
		a.event(r.Context(), c.ID, u.ID, map[bool]string{true: "pinned", false: "unpinned"}[pinned], lookupKinds[kind]+" for "+target)
	}
	back(w, r, caseURL(c, "investigation"))
}
