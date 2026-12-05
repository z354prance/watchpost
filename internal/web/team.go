package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Account ---------------------------------------------------------------------

type SessionInfo struct {
	Hash      string
	UserAgent string
	Created   time.Time
	LastSeen  time.Time
	Current   bool
}

type AccountInfo struct {
	Name       string
	NameLocked bool
	Theme      string
	AwayUntil  string
	AwayNote   string
	AIProvider string
	AIBaseURL  string
	AIModel    string
	HasAIKey   bool
	AIAllowed  bool
}

func (a *App) accountInfo(ctx context.Context, id int64) AccountInfo {
	var ai AccountInfo
	var key []byte
	a.db().QueryRowContext(ctx, `SELECT name, name_locked, theme, COALESCE(away_until::text,''), away_note, ai_provider, ai_base_url, ai_model, ai_key, ai_allowed
		FROM users WHERE id=$1`, id).Scan(&ai.Name, &ai.NameLocked, &ai.Theme, &ai.AwayUntil, &ai.AwayNote, &ai.AIProvider, &ai.AIBaseURL, &ai.AIModel, &key, &ai.AIAllowed)
	ai.HasAIKey = len(key) > 0
	return ai
}

func (a *App) accountPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	rows, err := a.db().QueryContext(ctx, `SELECT token_hash, user_agent, created_at, last_seen_at FROM sessions WHERE user_id=$1 AND expires_at > now() ORDER BY last_seen_at DESC`, u.ID)
	var sessions []SessionInfo
	if err == nil {
		for rows.Next() {
			var s SessionInfo
			rows.Scan(&s.Hash, &s.UserAgent, &s.Created, &s.LastSeen)
			s.Current = s.Hash == hashToken(u.token)
			s.UserAgent = describeAgent(s.UserAgent)
			sessions = append(sessions, s)
		}
		rows.Close()
	}
	var groups []string
	if gr, err := a.db().QueryContext(ctx, `SELECT g.name FROM group_members m JOIN work_groups g ON g.id=m.group_id WHERE m.user_id=$1 ORDER BY g.name`, u.ID); err == nil {
		for gr.Next() {
			var s string
			gr.Scan(&s)
			groups = append(groups, s)
		}
		gr.Close()
	}
	settings := a.aiSettings(ctx)
	a.render(w, r, u, "account", "Your account", map[string]any{"Section": "account", "AlertPrefs": a.alertPrefs(ctx, u.ID), "Mail": a.mailSettings(ctx), "MailKey": a.mailKeyInfo(ctx, u.ID), "Info": a.accountInfo(ctx, u.ID), "Sessions": sessions,
		"Groups": groups, "AIProviders": aiProviders, "CanEncrypt": len(a.aiKeyKey()) > 0, "Company": settings, "CompanyKey": a.companyAIKey() != ""})
}

func describeAgent(ua string) string {
	browser, os := "Browser", ""
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	switch {
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Mac OS"):
		os = "macOS"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	if os == "" {
		return browser
	}
	return browser + " on " + os
}

func (a *App) accountSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	switch r.FormValue("section") {
	case "profile":
		name := clip(r.FormValue("name"), 120)
		a.db().ExecContext(ctx, `UPDATE users SET name=$1, name_locked=$2 WHERE id=$3`, name, name != "", u.ID)
		flash(w, "Profile saved.")
	case "theme":
		th := r.FormValue("theme")
		if oneOf(th, []string{"system", "light", "dark"}) {
			a.db().ExecContext(ctx, `UPDATE users SET theme=$1 WHERE id=$2`, th, u.ID)
		}
		if r.FormValue("return") == "" { // the header switch reloads quietly
			flash(w, "Appearance saved.")
		}
	case "away":
		until := r.FormValue("away_until")
		if r.FormValue("clear") == "1" || until == "" {
			a.db().ExecContext(ctx, `UPDATE users SET away_until=NULL, away_note='' WHERE id=$1`, u.ID)
			a.event(ctx, 0, u.ID, "back from away", "")
			flash(w, "You're marked as available.")
		} else if _, err := time.Parse("2006-01-02", until); err == nil {
			a.db().ExecContext(ctx, `UPDATE users SET away_until=$1, away_note=$2 WHERE id=$3`, until, clip(r.FormValue("away_note"), 200), u.ID)
			a.event(ctx, 0, u.ID, "marked away", "until "+until)
			flash(w, "You're marked as away until "+until+". Teammates see this when assigning work.")
		}
	case "sessions":
		res, _ := a.db().ExecContext(ctx, `DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2`, u.ID, hashToken(u.token))
		n, _ := res.RowsAffected()
		flash(w, fmt.Sprintf("Signed out %d other session(s).", n))
	case "ai":
		a.saveUserAI(w, r, u)
	}
	back(w, r, "/account")
}

// Away status is shown wherever people are chosen.
type Away struct {
	Until string
	Note  string
}

func (a *App) awayMap(ctx context.Context) map[int64]Away {
	out := map[int64]Away{}
	rows, err := a.db().QueryContext(ctx, `SELECT id, away_until::text, away_note FROM users WHERE away_until >= $1`, a.today())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var aw Away
		rows.Scan(&id, &aw.Until, &aw.Note)
		out[id] = aw
	}
	return out
}

// Working groups ----------------------------------------------------------------

type Group struct {
	ID          int64
	Name        string
	Description string
	Members     []Person
	Open        int
	Unassigned  int
}

func (a *App) groups(ctx context.Context) []Group {
	rows, err := a.db().QueryContext(ctx, `SELECT g.id, g.name, g.description,
		(SELECT count(*) FROM cases c WHERE c.group_id=g.id AND c.status<>'closed'),
		(SELECT count(*) FROM cases c WHERE c.group_id=g.id AND c.status<>'closed' AND c.assignee_id IS NULL)
		FROM work_groups g ORDER BY g.name`)
	if err != nil {
		return nil
	}
	var out []Group
	for rows.Next() {
		var g Group
		rows.Scan(&g.ID, &g.Name, &g.Description, &g.Open, &g.Unassigned)
		out = append(out, g)
	}
	rows.Close()
	for i := range out {
		mr, err := a.db().QueryContext(ctx, `SELECT u.id, u.email, u.name, u.role, u.active FROM group_members m JOIN users u ON u.id=m.user_id
			WHERE m.group_id=$1 ORDER BY lower(COALESCE(NULLIF(u.name,''),u.email))`, out[i].ID)
		if err != nil {
			continue
		}
		for mr.Next() {
			var p Person
			mr.Scan(&p.ID, &p.Email, &p.Name, &p.Role, &p.Active)
			out[i].Members = append(out[i].Members, p)
		}
		mr.Close()
	}
	return out
}

func (a *App) adminGroups(w http.ResponseWriter, r *http.Request, u *User) {
	people, _ := a.people(r.Context(), true)
	a.render(w, r, u, "admin_groups", "Working groups", map[string]any{"Section": "admin", "Admin": "groups", "Groups": a.groups(r.Context()), "People": people})
}

func (a *App) adminGroupSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	id := formID(r.FormValue("id"))
	switch r.FormValue("action") {
	case "create":
		name := clip(r.FormValue("name"), 80)
		if name == "" {
			flashErr(w, "Give the group a name.")
			break
		}
		if _, err := a.db().ExecContext(ctx, `INSERT INTO work_groups (name, description) VALUES ($1,$2)`, name, clip(r.FormValue("description"), 300)); err != nil {
			flashErr(w, "A group with that name already exists.")
			break
		}
		a.configChange(ctx, u, "Working groups", name, nil, map[string]any{"name": name, "description": r.FormValue("description")})
	case "add":
		a.db().ExecContext(ctx, `INSERT INTO group_members VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, formID(r.FormValue("user")))
		a.configChange(ctx, u, "Working groups", a.groupName(ctx, id), nil, map[string]any{"member added": a.personName(ctx, formID(r.FormValue("user")))})
	case "remove":
		a.db().ExecContext(ctx, `DELETE FROM group_members WHERE group_id=$1 AND user_id=$2`, id, formID(r.FormValue("user")))
		a.configChange(ctx, u, "Working groups", a.groupName(ctx, id), map[string]any{"member": a.personName(ctx, formID(r.FormValue("user")))}, nil)
	case "delete":
		name := a.groupName(ctx, id)
		a.db().ExecContext(ctx, `DELETE FROM work_groups WHERE id=$1`, id)
		a.configChange(ctx, u, "Working groups", name, map[string]any{"name": name}, nil)
		flash(w, "Group deleted. Its cases keep their owners and are no longer in a group.")
	}
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (a *App) groupName(ctx context.Context, id int64) string {
	var n string
	a.db().QueryRowContext(ctx, `SELECT name FROM work_groups WHERE id=$1`, id).Scan(&n)
	return n
}

// caseTransfer moves a case (and optionally its linked cases) to a group,
// optionally handing it to a person, with a recorded reason.
func (a *App) caseTransfer(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	gid := formID(r.FormValue("group"))
	var group any
	gname := "no group"
	if gid > 0 {
		group = gid
		gname = a.groupName(ctx, gid)
	}
	var owner any
	oname := ""
	if oid := formID(r.FormValue("owner")); oid > 0 {
		owner = oid
		oname = a.personName(ctx, oid)
	}
	note := clip(r.FormValue("note"), 1000)
	ids := []int64{c.ID}
	refs := []string{c.Ref}
	if r.FormValue("linked") == "on" {
		for _, l := range a.links(ctx, c.ID) {
			if o, err := a.loadCase(ctx, l.Ref, nil); err == nil && o.Status != "closed" {
				ids = append(ids, o.ID)
				refs = append(refs, o.Ref)
			}
		}
	}
	for _, id := range ids {
		if owner != nil {
			a.db().ExecContext(ctx, `UPDATE cases SET group_id=$1, assignee_id=$2, version=version+1, updated_at=now() WHERE id=$3`, group, owner, id)
			a.db().ExecContext(ctx, `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, owner)
		} else if r.FormValue("unassign") == "on" {
			a.db().ExecContext(ctx, `UPDATE cases SET group_id=$1, assignee_id=NULL, version=version+1, updated_at=now() WHERE id=$2`, group, id)
		} else {
			a.db().ExecContext(ctx, `UPDATE cases SET group_id=$1, version=version+1, updated_at=now() WHERE id=$2`, group, id)
		}
		detail := "to " + gname
		if oname != "" {
			detail += ", owner " + oname
		}
		if len(ids) > 1 {
			detail += fmt.Sprintf(" (with %d linked)", len(ids)-1)
		}
		if note != "" {
			detail += ": " + note
		}
		a.event(ctx, id, u.ID, "transferred", detail)
	}
	if note != "" {
		a.db().ExecContext(ctx, `INSERT INTO notes (case_id, author_id, body) VALUES ($1,$2,$3)`, c.ID, u.ID, "Transfer to "+gname+": "+note)
	}
	flash(w, fmt.Sprintf("Transferred %s to %s.", strings.Join(refs, ", "), gname))
	http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
}

// Working summaries -----------------------------------------------------------

type WorkingSummary struct {
	ID       int64
	Title    string
	Body     string
	By       string
	At       time.Time
	Versions []SummaryVersion
	Members  []*Case
}

type SummaryVersion struct {
	Body string
	By   string
	At   time.Time
}

func (a *App) workingSummary(ctx context.Context, c *Case) *WorkingSummary {
	var sid sql.NullInt64
	a.db().QueryRowContext(ctx, `SELECT summary_id FROM cases WHERE id=$1`, c.ID).Scan(&sid)
	if !sid.Valid {
		return nil
	}
	ws := &WorkingSummary{ID: sid.Int64}
	a.db().QueryRowContext(ctx, `SELECT title FROM working_summaries WHERE id=$1`, ws.ID).Scan(&ws.Title)
	rows, err := a.db().QueryContext(ctx, `SELECT v.body, `+who("u")+`, v.created_at FROM working_summary_versions v LEFT JOIN users u ON u.id=v.author_id
		WHERE v.summary_id=$1 ORDER BY v.created_at DESC LIMIT 20`, ws.ID)
	if err == nil {
		for rows.Next() {
			var v SummaryVersion
			rows.Scan(&v.Body, &v.By, &v.At)
			ws.Versions = append(ws.Versions, v)
		}
		rows.Close()
	}
	if len(ws.Versions) > 0 {
		ws.Body, ws.By, ws.At = ws.Versions[0].Body, ws.Versions[0].By, ws.Versions[0].At
	}
	ws.Members, _ = a.queryCases(ctx, ` WHERE c.summary_id=$1 ORDER BY c.ref`, ws.ID)
	return ws
}

func (a *App) summarySave(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	body := clip(r.FormValue("body"), 20000)
	title := clip(r.FormValue("title"), 200)
	ws := a.workingSummary(ctx, c)
	switch r.FormValue("action") {
	case "start":
		if ws != nil {
			break
		}
		if title == "" {
			title = c.Title
		}
		var sid int64
		a.db().QueryRowContext(ctx, `INSERT INTO working_summaries (title) VALUES ($1) RETURNING id`, title).Scan(&sid)
		a.db().ExecContext(ctx, `INSERT INTO working_summary_versions (summary_id, body, author_id) VALUES ($1,$2,$3)`, sid, body, u.ID)
		// The case and every linked case share it, unless they already have their own.
		a.db().ExecContext(ctx, `UPDATE cases SET summary_id=$1 WHERE (id=$2 OR id IN (SELECT other_id FROM case_links WHERE case_id=$2)) AND summary_id IS NULL`, sid, c.ID)
		a.event(ctx, c.ID, u.ID, "working summary started", title)
	case "save":
		if ws == nil {
			break
		}
		if fmt.Sprint(len(ws.Versions)) != r.FormValue("versions") {
			flashErr(w, "Someone updated the working summary while you were editing. Your text is below the latest version; merge and save again.")
			a.db().ExecContext(ctx, `INSERT INTO drafts (user_id, key, body) VALUES ($1,$2,$3) ON CONFLICT (user_id,key) DO UPDATE SET body=excluded.body, updated_at=now()`,
				u.ID, fmt.Sprintf("summary-%d", ws.ID), body)
			break
		}
		if title != "" && title != ws.Title {
			a.db().ExecContext(ctx, `UPDATE working_summaries SET title=$1 WHERE id=$2`, title, ws.ID)
		}
		if body != ws.Body {
			a.db().ExecContext(ctx, `INSERT INTO working_summary_versions (summary_id, body, author_id) VALUES ($1,$2,$3)`, ws.ID, body, u.ID)
		}
		for _, m := range ws.Members {
			a.event(ctx, m.ID, u.ID, "working summary updated", ws.Title)
		}
		flash(w, "Working summary saved for all cases that share it.")
	case "leave":
		if ws != nil {
			a.db().ExecContext(ctx, `UPDATE cases SET summary_id=NULL WHERE id=$1`, c.ID)
			a.event(ctx, c.ID, u.ID, "left working summary", ws.Title+" (its history stays with the other cases)")
		}
	case "join":
		if other, err := a.loadCase(ctx, r.FormValue("ref"), nil); err == nil {
			if ows := a.workingSummary(ctx, other); ows != nil {
				a.db().ExecContext(ctx, `UPDATE cases SET summary_id=$1 WHERE id=$2`, ows.ID, c.ID)
				a.event(ctx, c.ID, u.ID, "joined working summary", ows.Title)
			}
		}
	}
	http.Redirect(w, r, caseURL(c, "")+"#summary", http.StatusSeeOther)
}

// Saved case views ------------------------------------------------------------

type CaseView struct {
	ID     int64
	Name   string
	Query  string
	Shared bool
	Mine   bool
	Owner  string
}

func (a *App) caseViews(ctx context.Context, u *User) []CaseView {
	rows, err := a.db().QueryContext(ctx, `SELECT v.id, v.name, v.query, v.shared, v.user_id=$1, `+who("u")+` FROM case_views v
		LEFT JOIN users u ON u.id=v.user_id WHERE v.user_id=$1 OR v.shared ORDER BY v.user_id<>$1, v.name`, u.ID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []CaseView
	for rows.Next() {
		var v CaseView
		rows.Scan(&v.ID, &v.Name, &v.Query, &v.Shared, &v.Mine, &v.Owner)
		out = append(out, v)
	}
	return out
}

func (a *App) caseViewSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	if id := formID(r.FormValue("delete")); id > 0 {
		a.db().ExecContext(ctx, `DELETE FROM case_views WHERE id=$1 AND (user_id=$2 OR $3)`, id, u.ID, u.IsAdmin())
		flash(w, "View deleted.")
		http.Redirect(w, r, "/cases", http.StatusSeeOther)
		return
	}
	name := clip(r.FormValue("name"), 60)
	q, err := url.ParseQuery(r.FormValue("query"))
	if name == "" || err != nil {
		flashErr(w, "Give the view a name.")
		http.Redirect(w, r, "/cases", http.StatusSeeOther)
		return
	}
	keep := url.Values{}
	for _, k := range []string{"view", "q", "kind", "status", "priority", "tag", "group"} {
		if v := q.Get(k); v != "" {
			keep.Set(k, v)
		}
	}
	a.db().ExecContext(ctx, `INSERT INTO case_views (user_id, name, query, shared) VALUES ($1,$2,$3,$4)`, u.ID, name, keep.Encode(), r.FormValue("shared") == "on")
	flash(w, "Saved view “"+name+"”.")
	http.Redirect(w, r, "/cases?"+keep.Encode(), http.StatusSeeOther)
}

// Productivity ------------------------------------------------------------------

type ProductivityRow struct {
	ID        int64
	Name      string
	Open      int
	Overdue   int
	Urgent    int
	Oldest    int
	Closed    int
	Reopened  int
	Decisions int
	Notes     int
	Away      string
}

func (a *App) productivity(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	days := int(formID(r.URL.Query().Get("days")))
	if days <= 0 || days > 365 {
		days = 30
	}
	since := time.Now().AddDate(0, 0, -days)
	rows, err := a.db().QueryContext(ctx, `SELECT u.id, `+who("u")+`, COALESCE(u.away_until::text,''),
		(SELECT count(*) FROM cases c WHERE c.assignee_id=u.id AND c.status<>'closed'),
		(SELECT count(*) FROM cases c WHERE c.assignee_id=u.id AND c.status<>'closed' AND c.due_on < $2),
		(SELECT count(*) FROM cases c WHERE c.assignee_id=u.id AND c.status<>'closed' AND c.priority='urgent'),
		COALESCE((SELECT max(date_part('day', now()-c.created_at))::int FROM cases c WHERE c.assignee_id=u.id AND c.status<>'closed'),0),
		(SELECT count(*) FROM events e WHERE e.actor_id=u.id AND e.action='closed' AND e.created_at >= $1),
		(SELECT count(*) FROM events e WHERE e.actor_id=u.id AND e.action='reopened' AND e.created_at >= $1),
		(SELECT count(*) FROM decisions d WHERE d.author_id=u.id AND d.created_at >= $1),
		(SELECT count(*) FROM notes n WHERE n.author_id=u.id AND n.created_at >= $1)
		FROM users u WHERE u.active ORDER BY 2`, since, a.today())
	if err != nil {
		a.fail(w, err)
		return
	}
	defer rows.Close()
	var list []ProductivityRow
	var totals ProductivityRow
	for rows.Next() {
		var p ProductivityRow
		rows.Scan(&p.ID, &p.Name, &p.Away, &p.Open, &p.Overdue, &p.Urgent, &p.Oldest, &p.Closed, &p.Reopened, &p.Decisions, &p.Notes)
		list = append(list, p)
		totals.Open += p.Open
		totals.Overdue += p.Overdue
		totals.Closed += p.Closed
		totals.Decisions += p.Decisions
	}
	var unassigned, aging int
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE assignee_id IS NULL), count(*) FILTER (WHERE created_at < now()-interval '30 days')
		FROM cases WHERE status<>'closed'`).Scan(&unassigned, &aging)
	var outcomes []struct {
		Outcome string
		N       int
	}
	if or, err := a.db().QueryContext(ctx, `SELECT outcome, count(*) FROM cases WHERE status='closed' AND closed_at >= $1 GROUP BY 1 ORDER BY 2 DESC`, since); err == nil {
		for or.Next() {
			var o struct {
				Outcome string
				N       int
			}
			or.Scan(&o.Outcome, &o.N)
			outcomes = append(outcomes, o)
		}
		or.Close()
	}
	a.render(w, r, u, "productivity", "Team productivity", map[string]any{"Section": "admin", "Admin": "productivity", "Rows": list, "Totals": totals,
		"Days": days, "Unassigned": unassigned, "Aging": aging, "Outcomes": outcomes})
}
