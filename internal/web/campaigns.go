package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Campaigns. Abuse arrives in bursts: many domains on the same nameservers
// or hosting, or with the same registrant. Watchpost records those signals
// for each case from its own lookups (DNS and RDAP, never the sites) and
// suggests grouping open cases that share one; a person names the campaign
// or dismisses the suggestion. A campaign page shows the cases side by side
// and acts on them together.

// Nameservers and networks that host huge numbers of unrelated sites:
// sharing them says nothing.
var genericNS = []string{"cloudflare.com", "domaincontrol.com", "registrar-servers.com", "awsdns", "azure-dns", "googledomains.com",
	"google.com", "nsone.net", "dnsimple.com", "digitalocean.com", "linode.com", "ovh.net", "hostgator.com", "bluehost.com",
	"wixdns.net", "squarespacedns.com", "shopify.com", "dynect.net", "ultradns", "akam.net", "name.com", "hostinger", "namecheaphosting.com",
	"parkingcrew.net", "sedoparking.com", "bodis.com", "above.com", "dan.com", "afternic.com", "epik.com"}

var genericNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17", "173.245.48.0/20", "103.21.244.0/22",
		"2606:4700::/32", "2803:f800::/32", "2400:cb00::/32"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func genericSignal(kind, value string) bool {
	switch kind {
	case "ns":
		for _, g := range genericNS {
			if strings.Contains(value, g) {
				return true
			}
		}
	case "ip":
		if ip, err := netip.ParseAddr(value); err == nil {
			for _, p := range genericNets {
				if p.Contains(ip) {
					return true
				}
			}
		}
	case "registrant":
		v := strings.ToLower(value)
		for _, w := range []string{"redacted", "privacy", "proxy", "protect", "withheld", "whoisguard", "domainsbyproxy", "not disclosed", "contact-form", "@abuse"} {
			if strings.Contains(v, w) {
				return true
			}
		}
	}
	return false
}

// indexSignals records a case's campaign signals from its newest lookups.
func (a *App) indexSignals(ctx context.Context, caseID int64, kind, target string) {
	if kind != "domain" || target == "" {
		return
	}
	db := a.db()
	sig := map[[2]string]bool{}
	var raw []byte
	if db.QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='dns' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`, caseID, target).Scan(&raw) == nil {
		var d struct {
			Records map[string][]string `json:"records"`
		}
		if json.Unmarshal(raw, &d) == nil {
			var ns []string
			for _, n := range d.Records["NS"] {
				ns = append(ns, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), "."))
			}
			sort.Strings(ns)
			if len(ns) > 0 {
				sig[[2]string{"ns", strings.Join(ns, " ")}] = true
			}
			for _, ip := range append(append([]string{}, d.Records["A"]...), d.Records["AAAA"]...) {
				sig[[2]string{"ip", strings.TrimSpace(ip)}] = true
			}
		}
	}
	if db.QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='rdap' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`, caseID, target).Scan(&raw) == nil {
		var r struct {
			Summary  map[string]string `json:"summary"`
			Entities []string          `json:"entities"`
		}
		if json.Unmarshal(raw, &r) == nil {
			if d := r.Summary["event: registration"]; len(d) >= 10 {
				sig[[2]string{"regday", d[:10]}] = true
			}
			for _, e := range r.Entities {
				roles, rest, ok := strings.Cut(e, ": ")
				if !ok || !strings.Contains(roles, "registrant") {
					continue
				}
				if at := strings.Index(rest, "<"); at >= 0 {
					if addr := strings.TrimSuffix(rest[at+1:], ">"); strings.Contains(addr, "@") {
						sig[[2]string{"registrant", strings.ToLower(strings.TrimSpace(addr))}] = true
					}
				}
			}
		}
		if n := registrarName(raw); n != "" {
			sig[[2]string{"registrar", n}] = true
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	tx.ExecContext(ctx, `DELETE FROM case_signals WHERE case_id=$1`, caseID)
	for k := range sig {
		if k[1] == "" || genericSignal(k[0], k[1]) {
			continue
		}
		tx.ExecContext(ctx, `INSERT INTO case_signals (case_id, kind, value) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, caseID, k[0], clip(k[1], 500))
	}
	tx.Commit()
}

// CampaignSuggestion is a group of open cases sharing one signal.
type CampaignSuggestion struct {
	Kind, Value string
	Count       int
	CaseIDs     []int64
	Refs        []string
	FirstDay    string
	LastDay     string
}

func (s CampaignSuggestion) What() string {
	switch s.Kind {
	case "ns":
		return "the same nameservers (" + s.Value + ")"
	case "ip":
		return "the same hosting address (" + s.Value + ")"
	}
	return "the same registrant (" + s.Value + ")"
}

func (s CampaignSuggestion) Name() string {
	switch s.Kind {
	case "ns":
		first, _, _ := strings.Cut(s.Value, " ")
		return "Nameservers " + first
	case "ip":
		return "Hosting " + s.Value
	}
	return "Registrant " + s.Value
}

// campaignSuggestions finds groups of three or more open cases, not yet in a
// campaign, that share nameservers, hosting or a registrant.
func (a *App) campaignSuggestions(ctx context.Context, limit int) []CampaignSuggestion {
	rows, err := a.db().QueryContext(ctx, `SELECT s.kind, s.value, count(DISTINCT s.case_id), array_agg(DISTINCT s.case_id), array_agg(DISTINCT c.ref)
		FROM case_signals s JOIN cases c ON c.id=s.case_id
		WHERE c.status<>'closed' AND s.kind IN ('ns','ip','registrant')
		  AND NOT EXISTS (SELECT 1 FROM campaign_cases cc JOIN campaigns k ON k.id=cc.campaign_id WHERE cc.case_id=s.case_id AND k.closed_at IS NULL)
		  AND NOT EXISTS (SELECT 1 FROM campaign_dismissed d WHERE d.kind=s.kind AND d.value=s.value)
		GROUP BY s.kind, s.value HAVING count(DISTINCT s.case_id) BETWEEN 3 AND 60
		ORDER BY count(DISTINCT s.case_id) DESC LIMIT $1`, limit)
	if err != nil {
		a.log.Printf("campaign suggestions: %v", err)
		return nil
	}
	defer rows.Close()
	var out []CampaignSuggestion
	for rows.Next() {
		var s CampaignSuggestion
		var ids pq.Int64Array
		var refs pq.StringArray
		if rows.Scan(&s.Kind, &s.Value, &s.Count, &ids, &refs) == nil {
			s.CaseIDs, s.Refs = ids, refs
			sort.Strings(s.Refs)
			out = append(out, s)
		}
	}
	rows.Close()
	for i := range out {
		a.db().QueryRowContext(ctx, `SELECT COALESCE(min(value),''), COALESCE(max(value),'') FROM case_signals WHERE kind='regday' AND case_id = ANY($1)`,
			pq.Array(out[i].CaseIDs)).Scan(&out[i].FirstDay, &out[i].LastDay)
	}
	return out
}

// Campaign is a named group of cases.
type Campaign struct {
	ID        int64
	Name      string
	Note      string
	Basis     string
	By        string
	CreatedAt time.Time
	ClosedAt  *time.Time
	Open      int
	Total     int
}

func (a *App) campaigns(ctx context.Context, where string, args ...any) []Campaign {
	rows, err := a.db().QueryContext(ctx, `SELECT k.id, k.name, k.note, k.basis, COALESCE(`+who("u")+`,''), k.created_at, k.closed_at,
		(SELECT count(*) FROM campaign_cases cc JOIN cases c ON c.id=cc.case_id WHERE cc.campaign_id=k.id AND c.status<>'closed'),
		(SELECT count(*) FROM campaign_cases cc JOIN cases c ON c.id=cc.case_id WHERE cc.campaign_id=k.id)
		FROM campaigns k LEFT JOIN users u ON u.id=k.created_by `+where, args...)
	if err != nil {
		a.log.Printf("campaigns: %v", err)
		return nil
	}
	defer rows.Close()
	var out []Campaign
	for rows.Next() {
		var c Campaign
		if rows.Scan(&c.ID, &c.Name, &c.Note, &c.Basis, &c.By, &c.CreatedAt, &c.ClosedAt, &c.Open, &c.Total) == nil {
			out = append(out, c)
		}
	}
	return out
}

// caseCampaigns lists the open campaigns a case belongs to.
func (a *App) caseCampaigns(ctx context.Context, caseID int64) []Campaign {
	return a.campaigns(ctx, `WHERE k.closed_at IS NULL AND EXISTS (SELECT 1 FROM campaign_cases cc WHERE cc.campaign_id=k.id AND cc.case_id=$1) ORDER BY k.id DESC`, caseID)
}

func (a *App) campaignsPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	a.render(w, r, u, "campaigns", "Campaigns", map[string]any{"Section": "cases",
		"Open":        a.campaigns(ctx, `WHERE k.closed_at IS NULL ORDER BY k.created_at DESC`),
		"Closed":      a.campaigns(ctx, `WHERE k.closed_at IS NOT NULL ORDER BY k.closed_at DESC LIMIT 30`),
		"Suggestions": a.campaignSuggestions(ctx, 10)})
}

func (a *App) campaignsAction(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	kind, value := r.FormValue("kind"), r.FormValue("value")
	back := "/campaigns"
	if rt := r.FormValue("return"); rt != "" {
		back = safeNext(rt)
	}
	switch r.FormValue("action") {
	case "dismiss":
		a.db().ExecContext(ctx, `INSERT INTO campaign_dismissed (kind, value, dismissed_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, kind, clip(value, 500), u.ID)
		flash(w, "Suggestion dismissed; it won't be offered again.")
	case "create":
		var sug *CampaignSuggestion
		for _, s := range a.campaignSuggestions(ctx, 50) {
			if s.Kind == kind && s.Value == value {
				s := s
				sug = &s
			}
		}
		if sug == nil {
			flashErr(w, "That suggestion is no longer current.")
			break
		}
		name := strings.TrimSpace(clip(r.FormValue("name"), 120))
		if name == "" {
			name = sug.Name()
		}
		var id int64
		if err := a.db().QueryRowContext(ctx, `INSERT INTO campaigns (name, basis, created_by) VALUES ($1,$2,$3) RETURNING id`,
			name, "Open cases sharing "+sug.What(), u.ID).Scan(&id); err != nil {
			a.fail(w, err)
			return
		}
		for _, cid := range sug.CaseIDs {
			a.db().ExecContext(ctx, `INSERT INTO campaign_cases (campaign_id, case_id, added_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, id, cid, u.ID)
			a.event(ctx, cid, u.ID, "campaign", "Added to campaign “"+name+"”: cases sharing "+sug.What())
		}
		flash(w, fmt.Sprintf("Campaign “%s” made with %d cases.", name, len(sug.CaseIDs)))
		back = fmt.Sprintf("/campaigns/%d", id)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// CampaignRow is one case on a campaign page.
type CampaignRow struct {
	*Case
	Registrar string
	Resolves  string
	Next      string
	Shared    []string
}

func (a *App) campaignPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	id := formID(r.PathValue("id"))
	list := a.campaigns(ctx, `WHERE k.id=$1`, id)
	if len(list) == 0 {
		a.fail(w, errNotFound)
		return
	}
	k := list[0]
	cases, _ := a.queryCases(ctx, ` WHERE c.id IN (SELECT case_id FROM campaign_cases WHERE campaign_id=$1) ORDER BY c.status='closed', c.created_at`, id)
	var ids []int64
	for _, c := range cases {
		ids = append(ids, c.ID)
	}
	facts := a.caseFactsFor(ctx, ids)
	// What the cases share, and how many share each.
	type shared struct {
		Kind, Value string
		N           int
	}
	var common []shared
	if rows, err := a.db().QueryContext(ctx, `SELECT kind, value, count(*) FROM case_signals WHERE case_id = ANY($1) AND kind<>'regday'
		GROUP BY kind, value HAVING count(*) > 1 ORDER BY count(*) DESC LIMIT 12`, pq.Array(ids)); err == nil {
		for rows.Next() {
			var s shared
			rows.Scan(&s.Kind, &s.Value, &s.N)
			common = append(common, s)
		}
		rows.Close()
	}
	var firstDay, lastDay string
	a.db().QueryRowContext(ctx, `SELECT COALESCE(min(value),''), COALESCE(max(value),'') FROM case_signals WHERE kind='regday' AND case_id = ANY($1)`, pq.Array(ids)).Scan(&firstDay, &lastDay)
	today := a.today()
	var rowsOut []CampaignRow
	for _, c := range cases {
		row := CampaignRow{Case: c, Next: nextStep(c, facts[c.ID], today)}
		a.db().QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM case_signals WHERE case_id=$1 AND kind='registrar' LIMIT 1),'')`, c.ID).Scan(&row.Registrar)
		if tw := a.takedownWatch(ctx, c.ID); tw != nil && tw.Last != nil && tw.Last.DNSOK {
			row.Resolves = map[bool]string{true: "resolves", false: "doesn't resolve"}[tw.Last.Resolves]
		}
		rowsOut = append(rowsOut, row)
	}
	people, _ := a.people(ctx, true)
	a.render(w, r, u, "campaign", k.Name+" · Campaign", map[string]any{"Section": "cases", "K": k, "Rows": rowsOut, "Shared": common,
		"FirstDay": firstDay, "LastDay": lastDay, "Categories": decisionCategories, "People": people, "HydraOn": hydraOn()})
}

func hydraOn() bool { _, _, ok := hydraConfig(); return ok }

// campaignAction acts on a campaign or on the cases ticked on its page.
func (a *App) campaignAction(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	id := formID(r.PathValue("id"))
	list := a.campaigns(ctx, `WHERE k.id=$1`, id)
	if len(list) == 0 {
		a.fail(w, errNotFound)
		return
	}
	k := list[0]
	back := fmt.Sprintf("/campaigns/%d", id)
	r.ParseForm()
	var picked []*Case
	for _, cid := range formIDs(r) {
		if cs, _ := a.queryCases(ctx, ` WHERE c.id=$1 AND c.id IN (SELECT case_id FROM campaign_cases WHERE campaign_id=$2)`, cid, id); len(cs) == 1 {
			picked = append(picked, cs[0])
		}
	}
	need := func() bool {
		if len(picked) == 0 {
			flashErr(w, "Tick at least one case.")
			return false
		}
		return true
	}
	switch r.FormValue("action") {
	case "rename":
		name := strings.TrimSpace(clip(r.FormValue("name"), 120))
		if name != "" {
			a.db().ExecContext(ctx, `UPDATE campaigns SET name=$2, note=$3 WHERE id=$1`, id, name, clip(r.FormValue("note"), 4000))
			flash(w, "Saved.")
		}
	case "add":
		c, err := a.loadCase(ctx, strings.TrimSpace(r.FormValue("ref")), u)
		if err != nil {
			flashErr(w, "No case "+clip(r.FormValue("ref"), 40)+" was found.")
			break
		}
		a.db().ExecContext(ctx, `INSERT INTO campaign_cases (campaign_id, case_id, added_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, id, c.ID, u.ID)
		a.event(ctx, c.ID, u.ID, "campaign", "Added to campaign “"+k.Name+"”")
		flash(w, c.Ref+" added.")
	case "remove":
		if !need() {
			break
		}
		for _, c := range picked {
			a.db().ExecContext(ctx, `DELETE FROM campaign_cases WHERE campaign_id=$1 AND case_id=$2`, id, c.ID)
			a.event(ctx, c.ID, u.ID, "campaign", "Removed from campaign “"+k.Name+"”")
		}
		flash(w, fmt.Sprintf("Removed %d case(s) from the campaign.", len(picked)))
	case "assign":
		if !need() {
			break
		}
		who := formID(r.FormValue("assignee"))
		if who == 0 {
			who = u.ID
		}
		for _, c := range picked {
			a.db().ExecContext(ctx, `UPDATE cases SET assignee_id=$2, status=CASE WHEN status='new' THEN 'investigating' ELSE status END, version=version+1, updated_at=now() WHERE id=$1`, c.ID, who)
			a.event(ctx, c.ID, u.ID, "assigned", a.personName(ctx, who)+" (campaign “"+k.Name+"”)")
		}
		flash(w, fmt.Sprintf("Assigned %d case(s).", len(picked)))
	case "capture":
		if !need() || !hydraOn() {
			break
		}
		n := 0
		for _, c := range picked {
			if c.Target == "" || c.Kind == "complaint" {
				continue
			}
			if _, err := a.db().ExecContext(ctx, `INSERT INTO hydra_captures (case_id, target, country, device, ref, requested_by) VALUES ($1,$2,$3,'desktop',$4,$5)`,
				c.ID, c.Target, hydraDefaultCountry(), c.Ref, u.ID); err == nil {
				a.event(ctx, c.ID, u.ID, "screenshot requested", c.Target+" (campaign “"+k.Name+"”)")
				n++
			}
		}
		a.wakeHydra()
		flash(w, fmt.Sprintf("Capturing %d page(s); each lands in its case's evidence.", n))
	case "decision":
		if !need() {
			break
		}
		cat, why := r.FormValue("category"), strings.TrimSpace(clip(r.FormValue("rationale"), 20000))
		if !oneOf(cat, decisionCategories) || why == "" {
			flashErr(w, "Choose a category and explain the decision.")
			break
		}
		for _, c := range picked {
			a.db().ExecContext(ctx, `INSERT INTO decisions (case_id, author_id, category, rationale) VALUES ($1,$2,$3,$4)`, c.ID, u.ID, cat, why+"\n\n(Recorded for campaign “"+k.Name+"”.)")
			a.event(ctx, c.ID, u.ID, "decision", cat+" (campaign “"+k.Name+"”)")
		}
		flash(w, fmt.Sprintf("Recorded the decision on %d case(s).", len(picked)))
	case "close":
		a.db().ExecContext(ctx, `UPDATE campaigns SET closed_at=now() WHERE id=$1`, id)
		flash(w, "Campaign closed. Its cases are unchanged.")
	case "reopen":
		a.db().ExecContext(ctx, `UPDATE campaigns SET closed_at=NULL WHERE id=$1`, id)
		flash(w, "Campaign reopened.")
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}
