package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

var (
	kinds              = []string{"domain", "ip", "url", "email", "complaint"}
	statuses           = []string{"new", "investigating", "waiting", "closed"}
	priorities         = []string{"low", "normal", "high", "urgent"}
	outcomes           = []string{"Confirmed abuse", "Taken down", "Insufficient evidence", "Referred elsewhere", "Not abuse", "Duplicate"}
	decisionCategories = []string{"Assessment", "Action taken", "Report sent", "No action", "Referral"}
)

func oneOf(v string, list []string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (a *App) caseList(w http.ResponseWriter, r *http.Request, u *User) {
	q := r.URL.Query()
	view := q.Get("view")
	if view == "" {
		view = "active"
	}
	var where []string
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	switch view {
	case "active":
		where = append(where, "c.status<>'closed'")
	case "mine":
		where = append(where, "c.status<>'closed'", "c.assignee_id="+arg(u.ID))
	case "unassigned":
		where = append(where, "c.status<>'closed'", "c.assignee_id IS NULL")
	case "watching":
		where = append(where, "EXISTS(SELECT 1 FROM watches x WHERE x.case_id=c.id AND x.user_id="+arg(u.ID)+")")
	case "closed":
		where = append(where, "c.status='closed'")
	case "all":
	}
	if s := q.Get("status"); oneOf(s, statuses) {
		where = append(where, "c.status="+arg(s))
	}
	if k := q.Get("kind"); oneOf(k, kinds) {
		where = append(where, "c.kind="+arg(k))
	}
	if p := q.Get("priority"); oneOf(p, priorities) {
		where = append(where, "c.priority="+arg(p))
	}
	switch q.Get("due") {
	case "overdue":
		where = append(where, "c.status<>'closed' AND c.due_on < "+arg(a.today()))
	case "today":
		where = append(where, "c.due_on = "+arg(a.today()))
	}
	if g := formID(q.Get("group")); g > 0 {
		where = append(where, "c.group_id="+arg(g))
	}
	if q.Get("view") == "mygroups" {
		where = append(where, "c.status<>'closed'", "c.group_id IN (SELECT group_id FROM group_members WHERE user_id="+arg(u.ID)+")")
	}
	if q.Get("snoozed") == "1" {
		where = append(where, "c.snoozed_until > "+arg(a.today())+"::date")
	}
	if k := formID(q.Get("campaign")); k > 0 {
		where = append(where, "c.id IN (SELECT case_id FROM campaign_cases WHERE campaign_id="+arg(k)+")")
	}
	if t := strings.TrimSpace(q.Get("tag")); t != "" {
		where = append(where, "EXISTS(SELECT 1 FROM case_tags t WHERE t.case_id=c.id AND t.tag="+arg(strings.ToLower(t))+")")
	}
	var filterNote string
	for _, role := range []string{"registrar", "network"} {
		if v := strings.TrimSpace(q.Get(role)); v != "" {
			where = append(where, "EXISTS(SELECT 1 FROM case_providers p WHERE p.case_id=c.id AND p.role='"+role+"' AND p.name="+arg(v)+")")
			filterNote = map[string]string{"registrar": "Registrar", "network": "Hosting network"}[role] + ": " + v
		}
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("inbox"))); v != "" {
		where = append(where, "c.inbox_address="+arg(v))
		filterNote = "Came in on " + v
	}
	if v := q.Get("inboxkind"); oneOf(v, inboxKinds) {
		where = append(where, "c.inbox_kind="+arg(v))
		filterNote = map[string]string{"abuse": "Abuse inboxes", "compliance": "Compliance inboxes", "other": "Other inboxes"}[v]
	}
	if v := q.Get("indicator"); v != "" {
		if k, val, ok := strings.Cut(v, ":"); ok && oneOf(k, indicatorKinds) {
			where = append(where, "EXISTS(SELECT 1 FROM case_indicators i WHERE i.case_id=c.id AND i.kind="+arg(k)+" AND i.value="+arg(val)+")")
			filterNote = "Indicator: " + val
		}
	}
	search := investigate.Refang(strings.TrimSpace(q.Get("q")))
	if search != "" {
		like := arg("%" + strings.ReplaceAll(strings.ReplaceAll(search, `\`, `\\`), "%", `\%`) + "%")
		where = append(where, "(c.search @@ plainto_tsquery('simple',"+arg(search)+") OR c.ref ILIKE "+like+" OR c.target ILIKE "+like+" OR c.reported_as ILIKE "+like+" OR c.title ILIKE "+like+
			" OR EXISTS(SELECT 1 FROM notes n WHERE n.case_id=c.id AND n.body ILIKE "+like+")"+
			" OR EXISTS(SELECT 1 FROM files f WHERE f.case_id=c.id AND (f.sha256="+arg(strings.ToLower(search))+" OR f.name ILIKE "+like+"))"+
			" OR EXISTS(SELECT 1 FROM email_analyses e WHERE e.case_id=c.id AND e.result::text ILIKE "+like+")"+
			" OR EXISTS(SELECT 1 FROM emails m WHERE m.case_id=c.id AND (m.subject ILIKE "+like+" OR m.from_addr ILIKE "+like+" OR m.to_addr ILIKE "+like+" OR m.body ILIKE "+like+")))")
	}
	sql := ""
	if len(where) > 0 {
		sql = " WHERE " + strings.Join(where, " AND ")
	}
	sql += ` ORDER BY CASE c.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END,
		c.due_on NULLS LAST, c.updated_at DESC LIMIT 300`
	cases, err := a.queryCases(r.Context(), sql, args...)
	if err != nil {
		a.fail(w, err)
		return
	}
	var ids []int64
	for _, c := range cases {
		ids = append(ids, c.ID)
	}
	facts := a.caseFactsFor(r.Context(), ids)
	nexts := map[int64]string{}
	for _, c := range cases {
		nexts[c.ID] = nextStep(c, facts[c.ID], a.today())
	}
	a.render(w, r, u, "cases", "Cases", map[string]any{"Section": "cases", "Cases": cases, "View": view, "Q": q, "Next": nexts, "Today": a.today(), "Return": r.URL.RequestURI(),
		"Kinds": kinds, "Statuses": statuses, "Priorities": priorities, "Views": a.caseViews(r.Context(), u), "Groups": a.groups(r.Context()),
		"RawQuery": r.URL.RawQuery, "FilterNote": filterNote, "People": peopleOrNil(a, r), "Outcomes": outcomes,
		"InboxKinds": a.inboxKindsInUse(r.Context()), "InboxKind": q.Get("inboxkind")})
}

func peopleOrNil(a *App, r *http.Request) []Person {
	p, _ := a.people(r.Context(), true)
	return p
}

func (a *App) caseNew(w http.ResponseWriter, r *http.Request, u *User) {
	people, _ := a.people(r.Context(), true)
	kind := r.URL.Query().Get("kind")
	if !oneOf(kind, kinds) {
		kind = "domain"
	}
	data := map[string]any{"Section": "cases", "Kinds": kinds, "Priorities": priorities, "Priority": "normal",
		"People": people, "Kind": kind, "Target": r.URL.Query().Get("target"), "Presets": a.presets(r.Context(), true),
		"Groups": a.groups(r.Context()), "Away": a.awayMap(r.Context())}
	if id := formID(r.URL.Query().Get("preset")); id > 0 {
		for _, p := range data["Presets"].([]Preset) {
			if p.ID == id {
				data["Preset"], data["Kind"], data["Priority"] = p, p.Kind, p.Priority
			}
		}
	}
	a.render(w, r, u, "case_new", "New case", data)
}

func (a *App) caseCreate(w http.ResponseWriter, r *http.Request, u *User) {
	kind := r.FormValue("kind")
	title := clip(r.FormValue("title"), 200)
	target := clip(investigate.Refang(r.FormValue("target")), 2000)
	priority := r.FormValue("priority")
	if !oneOf(kind, kinds) || !oneOf(priority, priorities) {
		flashErr(w, "Choose a case type and priority.")
		http.Redirect(w, r, "/cases/new", http.StatusSeeOther)
		return
	}
	if kind != "complaint" && target == "" {
		flashErr(w, "Enter the "+kind+" this case is about.")
		http.Redirect(w, r, "/cases/new?kind="+kind, http.StatusSeeOther)
		return
	}
	if kind == "ip" {
		if addr, err := netip.ParseAddr(target); err != nil {
			flashErr(w, "That is not a valid IP address.")
			http.Redirect(w, r, "/cases/new?kind=ip", http.StatusSeeOther)
			return
		} else {
			target = addr.String()
		}
	}
	if kind == "domain" {
		target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	}
	var preset *Preset
	if pid := formID(r.FormValue("preset")); pid > 0 {
		for _, p := range a.presets(r.Context(), true) {
			if p.ID == pid {
				pp := p
				preset = &pp
			}
		}
	}
	if title == "" && preset != nil && preset.TitlePrefix != "" {
		title = clip(preset.TitlePrefix+fallback(target, preset.Name), 200)
	}
	if title == "" {
		if target != "" {
			title = map[string]string{"domain": "Domain", "ip": "IP", "url": "URL", "email": "Email"}[kind] + " report: " + target
		} else {
			title = "Complaint"
		}
	}
	due := r.FormValue("due_on")
	var dueArg any
	if _, err := time.Parse("2006-01-02", due); err == nil {
		dueArg = due
	}
	var assignee any
	if id := formID(r.FormValue("assignee")); id > 0 {
		assignee = id
	}
	if r.FormValue("confirm_duplicate") != "1" {
		if dups := a.findDuplicates(r.Context(), kind, target); len(dups) > 0 {
			var fields [][2]string
			for k, vs := range r.PostForm {
				if k == "csrf" || k == "confirm_duplicate" {
					continue
				}
				for _, v := range vs {
					fields = append(fields, [2]string{k, v})
				}
			}
			sort.Slice(fields, func(i, j int) bool { return fields[i][0] < fields[j][0] })
			a.render(w, r, u, "case_duplicate", "Possible duplicate", map[string]any{"Section": "cases", "Matches": dups, "Fields": fields, "Target": target, "Kind": kind})
			return
		}
	}
	var id int64
	var ref string
	var group any
	if gid := formID(r.FormValue("group")); gid > 0 {
		group = gid
	}
	err := a.db().QueryRowContext(r.Context(), `INSERT INTO cases (ref, kind, title, target, summary, reporter, priority, assignee_id, created_by, due_on, status, group_id)
		VALUES ('WP-' || nextval('case_number_seq'), $1,$2,$3,$4,$5,$6,$7,$8,$9, CASE WHEN $7::bigint IS NULL THEN 'new' ELSE 'investigating' END, $10)
		RETURNING id, ref`, kind, title, target, clip(r.FormValue("summary"), 20000), clip(r.FormValue("reporter"), 500), priority, assignee, u.ID, dueArg, group).Scan(&id, &ref)
	if err != nil {
		a.fail(w, err)
		return
	}
	for _, t := range strings.Split(r.FormValue("tags"), ",") {
		if t = normTag(t); t != "" {
			a.db().ExecContext(r.Context(), `INSERT INTO case_tags VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, t)
		}
	}
	a.db().ExecContext(r.Context(), `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, u.ID)
	a.event(r.Context(), id, u.ID, "created", kind+" case "+target+map[bool]string{true: " (preset: " + func() string {
		if preset != nil {
			return preset.Name
		}
		return ""
	}() + ")", false: ""}[preset != nil])
	if preset != nil && preset.ChecklistID > 0 {
		for _, t := range a.checklistTemplates(r.Context(), true) {
			if t.ID == preset.ChecklistID {
				a.addChecklist(r.Context(), id, u.ID, t.Name, t.Steps)
			}
		}
	}
	if assignee != nil {
		a.event(r.Context(), id, u.ID, "assigned", a.personName(r.Context(), assignee.(int64)))
	}
	if r.FormValue("run_lookups") == "on" && kind != "complaint" {
		a.startLookups(id, kind, target, u.ID, []string{"dns", "rdap", "contacts"})
	}
	a.autoTakedown(r.Context(), id, kind, target)
	flash(w, "Case "+ref+" created.")
	http.Redirect(w, r, "/cases/"+ref, http.StatusSeeOther)
}

func normTag(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	t = strings.Join(strings.Fields(t), "-")
	return clip(t, 40)
}

func (a *App) personName(ctx context.Context, id int64) string {
	var n string
	a.db().QueryRowContext(ctx, `SELECT `+who("u")+` FROM users u WHERE id=$1`, id).Scan(&n)
	return n
}

func (a *App) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, errNotFound) {
		a.renderStatus(w, http.StatusNotFound, "Not found", "That case or record does not exist, or it was deleted.", false)
		return
	}
	a.log.Printf("error: %v", err)
	a.renderStatus(w, http.StatusInternalServerError, "Something went wrong", "The error was logged. Try again, and check the Logs tab in Vibe if it keeps happening.", false)
}

func (a *App) caseFor(w http.ResponseWriter, r *http.Request, u *User) *Case {
	c, err := a.loadCase(r.Context(), r.PathValue("ref"), u)
	if err != nil {
		a.fail(w, err)
		return nil
	}
	return c
}

func caseURL(c *Case, tab string) string {
	switch tab {
	case "investigation":
		tab = "evidence"
	case "exports":
		return "/cases/" + c.Ref + "?tab=activity#exports"
	case "decisions":
		return "/cases/" + c.Ref + "#decisions"
	}
	if tab == "" || tab == "overview" {
		return "/cases/" + c.Ref
	}
	return "/cases/" + c.Ref + "?tab=" + url.QueryEscape(tab)
}

func (a *App) caseView(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	tab := r.URL.Query().Get("tab")
	// Four tabs: decisions show on the overview, lookups with the evidence,
	// exports with the activity. Old links still land in the right place.
	switch tab {
	case "investigation":
		tab = "evidence"
	case "decisions":
		tab = "overview"
	case "exports":
		tab = "activity"
	}
	if !oneOf(tab, []string{"overview", "evidence", "correspondence", "activity"}) {
		tab = "overview"
	}
	data := map[string]any{"Section": "cases", "Case": c, "Tab": tab, "Statuses": statuses, "Priorities": priorities,
		"Outcomes": outcomes, "DecisionCategories": decisionCategories}
	people, _ := a.people(ctx, true)
	data["People"] = people
	data["Notes"] = a.notes(ctx, c.ID, u.ID)
	var lastEvent, lastNote int64
	a.db().QueryRowContext(ctx, `SELECT COALESCE(max(id),0) FROM events WHERE case_id=$1`, c.ID).Scan(&lastEvent)
	a.db().QueryRowContext(ctx, `SELECT COALESCE(max(id),0) FROM notes WHERE case_id=$1`, c.ID).Scan(&lastNote)
	data["LastEvent"], data["LastNote"] = lastEvent, lastNote
	data["Followups"] = a.followups(ctx, "WHERE f.case_id=$1 ORDER BY f.done_at IS NOT NULL, f.due_on", c.ID)
	data["Escalations"] = a.escalations(ctx, "WHERE e.case_id=$1 ORDER BY e.status, e.created_at DESC", c.ID)
	data["Links"] = a.links(ctx, c.ID)
	data["Files"] = a.files(ctx, c.ID)
	data["Lookups"] = a.lookups(ctx, c.ID)
	data["Schedules"] = a.schedules(ctx, c.ID)
	data["Weekdays"] = weekdays
	data["Today"] = a.today()
	data["Analyses"] = a.emails(ctx, c.ID)
	data["Decisions"] = a.decisions(ctx, c.ID)
	data["Comms"] = a.communications(ctx, c.ID)
	data["Letters"] = a.letters(ctx, c.ID)
	data["Emails"] = a.caseEmails(ctx, c.ID)
	data["Threads"] = threads(data["Emails"].([]Email))
	data["OtherChannels"] = otherChannels
	data["Exports"] = a.exports(ctx, c.ID)
	if tab == "activity" {
		data["Events"] = a.events(ctx, "WHERE e.case_id=$1 ORDER BY e.created_at DESC LIMIT 500", c.ID)
	}
	if tab == "evidence" {
		data["Hydra"] = a.hydraCaseData(ctx, c)
	}
	if tab == "correspondence" {
		data["Templates"] = a.templates(ctx, true)
		data["Letterheads"] = a.letterheads(ctx, true)
	}
	running := false
	for _, l := range data["Lookups"].([]Lookup) {
		if l.Status == "running" {
			running = true
		}
	}
	data["Running"] = running
	if t, err := investigate.TargetFor(c.Kind, c.Target); err == nil {
		data["LookupTarget"] = t
	}
	var pinned []Note
	for _, n := range data["Notes"].([]Note) {
		if n.Pinned {
			pinned = append(pinned, n)
		}
	}
	data["Pinned"] = pinned
	var pinnedLookups []Lookup
	for _, l := range data["Lookups"].([]Lookup) {
		if l.Pinned {
			pinnedLookups = append(pinnedLookups, l)
		}
	}
	data["PinnedLookups"] = pinnedLookups
	data["Checklists"] = a.caseChecklists(ctx, c.ID)
	data["ChecklistTemplates"] = a.checklistTemplates(ctx, true)
	data["NoteTemplates"] = a.noteTemplates(ctx, true)
	if tid := formID(r.URL.Query().Get("tpl")); tid > 0 {
		for _, t := range data["NoteTemplates"].([]NoteTemplate) {
			if t.ID == tid {
				data["NoteBody"] = t.Body
			}
		}
	}
	if tab == "overview" {
		data["Related"] = a.relatedCases(ctx, c, u)
		data["Summary"] = a.workingSummary(ctx, c)
	}
	data["Groups"] = a.groups(ctx)
	data["Away"] = a.awayMap(ctx)
	var gid int64
	a.db().QueryRowContext(ctx, `SELECT COALESCE(group_id,0) FROM cases WHERE id=$1`, c.ID).Scan(&gid)
	data["GroupID"] = gid
	data["GroupName"] = a.groupName(ctx, gid)
	data["Subdomains"] = a.subdomains(ctx, c.ID)
	if t, ok := data["LookupTarget"]; ok {
		data["Tools"] = externalTools(t.(investigate.Target))
	}
	compare := map[string]int{}
	for _, l := range data["Lookups"].([]Lookup) {
		if l.Status == "done" {
			compare[l.Kind+"|"+l.Target]++
		}
	}
	data["Comparable"] = compare
	data["Takedown"] = a.takedownWatch(ctx, c.ID)
	if t, ok := takedownTarget(c); ok {
		data["TakedownTarget"] = t
	}
	data["TakedownEvery"], data["TakedownDays"] = takedownEvery, takedownDays
	data["Health"] = lookupHealth(c, data["Lookups"].([]Lookup), data["Subdomains"].([]Subdomain), time.Now())
	data["Linked"] = a.caseLibrary(ctx, c.ID)
	data["Library"] = a.library(ctx, true, "")
	data["Citations"] = a.citations(ctx, c.ID)
	data["Reviews"] = a.reviews(ctx, `WHERE r.case_id=$1 ORDER BY r.created_at DESC`, c.ID)
	data["AI"] = a.aiAvailable(ctx, u)
	// Opening a case marks its mentions of you as read.
	a.db().ExecContext(ctx, `UPDATE mentions SET read_at=now() WHERE case_id=$1 AND user_id=$2 AND read_at IS NULL`, c.ID, u.ID)
	// The header: registrar, whether the domain resolves, the next step, and
	// a reply for the reporter.
	facts := a.caseFactsFor(ctx, []int64{c.ID})[c.ID]
	data["Next"] = nextStep(c, facts, a.today())
	data["Campaigns"] = a.caseCampaigns(ctx, c.ID)
	data["Facts"] = facts
	registrar := ""
	if c.Kind == "domain" {
		if n, _, ok := a.caseRegistrar(ctx, c.ID, c.Target); ok {
			data["Registrar"], registrar = n, n
		}
	}
	data["NextAction"] = nextAction(c, facts, registrar)
	if tw, ok := data["Takedown"].(*TakedownWatch); ok && tw != nil && tw.Last != nil && tw.Last.DNSOK {
		data["Resolves"] = map[bool]string{true: "yes", false: "no"}[tw.Last.Resolves]
		data["ResolvesAt"] = tw.LastCheck
	}
	if c.Reporter != "" || c.InboxAddress != "" {
		data["Replies"] = a.replyOptions(ctx, c)
		data["ReplyKind"] = defaultReplyKind(c, facts)
	}
	a.render(w, r, u, "case", c.Ref+" · "+c.Title, data)
}

func (a *App) notes(ctx context.Context, caseID, me int64) []Note {
	rows, err := a.db().QueryContext(ctx, `SELECT n.id, `+who("u")+`, COALESCE(n.author_id,0), n.body, n.pinned, n.created_at
		FROM notes n LEFT JOIN users u ON u.id=n.author_id WHERE n.case_id=$1 ORDER BY n.created_at LIMIT 1000`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Note
	for rows.Next() {
		var n Note
		rows.Scan(&n.ID, &n.Author, &n.AuthorID, &n.Body, &n.Pinned, &n.CreatedAt)
		n.Mine = n.AuthorID == me
		out = append(out, n)
	}
	return out
}

func (a *App) links(ctx context.Context, caseID int64) []LinkedCase {
	rows, err := a.db().QueryContext(ctx, `SELECT o.ref, o.title, o.status, l.note FROM case_links l JOIN cases o ON o.id=l.other_id WHERE l.case_id=$1 ORDER BY o.ref`, caseID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []LinkedCase
	for rows.Next() {
		var l LinkedCase
		rows.Scan(&l.Ref, &l.Title, &l.Status, &l.Note)
		out = append(out, l)
	}
	return out
}

func (a *App) events(ctx context.Context, where string, args ...any) []Event {
	rows, err := a.db().QueryContext(ctx, `SELECT e.id, COALESCE(c.ref,''), `+who("u")+`, e.action, e.detail, e.created_at
		FROM events e LEFT JOIN users u ON u.id=e.actor_id LEFT JOIN cases c ON c.id=e.case_id `+where, args...)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		rows.Scan(&e.ID, &e.CaseRef, &e.Actor, &e.Action, &e.Detail, &e.CreatedAt)
		out = append(out, e)
	}
	return out
}

func (a *App) caseUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	if fmt.Sprint(c.Version) != r.FormValue("version") {
		a.renderConflict(w, r, u, c)
		return
	}
	title := clip(r.FormValue("title"), 200)
	if title == "" {
		title = c.Title
	}
	status := r.FormValue("status")
	if !oneOf(status, statuses) || status == "closed" {
		status = c.Status
	}
	priority := r.FormValue("priority")
	if !oneOf(priority, priorities) {
		priority = c.Priority
	}
	var assignee any
	newAssignee := formID(r.FormValue("assignee"))
	if newAssignee > 0 {
		assignee = newAssignee
	}
	due := r.FormValue("due_on")
	var dueArg any
	if _, err := time.Parse("2006-01-02", due); err == nil {
		dueArg = due
	}
	res, err := a.db().ExecContext(r.Context(), `UPDATE cases SET title=$1, target=$2, summary=$3, reporter=$4, status=$5, priority=$6,
		assignee_id=$7, due_on=$8, version=version+1, updated_at=now() WHERE id=$9 AND version=$10`,
		title, clip(investigate.Refang(r.FormValue("target")), 2000), clip(r.FormValue("summary"), 20000), clip(r.FormValue("reporter"), 500),
		status, priority, assignee, dueArg, c.ID, c.Version)
	if err != nil {
		a.fail(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if fresh, err := a.loadCase(r.Context(), c.Ref, u); err == nil {
			a.renderConflict(w, r, u, fresh)
			return
		}
		flashErr(w, "Someone else changed this case while you were editing. Review the latest details and save again.")
		http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
		return
	}
	var changes []string
	if status != c.Status {
		changes = append(changes, "status "+c.Status+" → "+status)
	}
	if priority != c.Priority {
		changes = append(changes, "priority "+c.Priority+" → "+priority)
	}
	if newAssignee != c.AssigneeID {
		name := "nobody"
		if newAssignee > 0 {
			name = a.personName(r.Context(), newAssignee)
		}
		a.event(r.Context(), c.ID, u.ID, "assigned", name)
		if newAssignee > 0 && newAssignee != u.ID {
			a.db().ExecContext(r.Context(), `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, newAssignee)
		}
	}
	if due != c.DueOn {
		changes = append(changes, "due date → "+map[bool]string{true: "none", false: due}[due == ""])
	}
	if title != c.Title || r.FormValue("summary") != c.Summary || investigate.Refang(r.FormValue("target")) != c.Target || r.FormValue("reporter") != c.Reporter {
		changes = append(changes, "details edited")
	}
	if len(changes) > 0 {
		a.event(r.Context(), c.ID, u.ID, "updated", strings.Join(changes, "; "))
	}
	flash(w, "Case saved.")
	http.Redirect(w, r, caseURL(c, r.FormValue("tab")), http.StatusSeeOther)
}

func (a *App) caseClaim(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	a.db().ExecContext(r.Context(), `UPDATE cases SET assignee_id=$1, status=CASE WHEN status='new' THEN 'investigating' ELSE status END,
		version=version+1, updated_at=now() WHERE id=$2`, u.ID, c.ID)
	a.db().ExecContext(r.Context(), `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, u.ID)
	a.event(r.Context(), c.ID, u.ID, "assigned", u.Display()+" took the case")
	flash(w, "You now own "+c.Ref+".")
	back(w, r, caseURL(c, ""))
}

func (a *App) caseWatch(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	if c.Watching {
		a.db().ExecContext(r.Context(), `DELETE FROM watches WHERE case_id=$1 AND user_id=$2`, c.ID, u.ID)
		flash(w, "Stopped watching "+c.Ref+".")
	} else {
		a.db().ExecContext(r.Context(), `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, u.ID)
		flash(w, "Watching "+c.Ref+". It appears on your My work page.")
	}
	back(w, r, caseURL(c, ""))
}

func (a *App) noteCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	body := strings.TrimSpace(r.FormValue("body"))
	if body == "" {
		http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
		return
	}
	body = clip(body, 20000)
	ctx := r.Context()
	var noteID int64
	if err := a.db().QueryRowContext(ctx, `INSERT INTO notes (case_id, author_id, body) VALUES ($1,$2,$3) RETURNING id`, c.ID, u.ID, body).Scan(&noteID); err != nil {
		a.fail(w, err)
		return
	}
	a.db().ExecContext(ctx, `UPDATE cases SET updated_at=now() WHERE id=$1`, c.ID)
	mentioned := a.recordMentions(ctx, c.ID, noteID, body, u.ID)
	detail := clip(body, 140)
	if len(mentioned) > 0 {
		detail += " (mentioned " + strings.Join(mentioned, ", ") + ")"
	}
	a.event(ctx, c.ID, u.ID, "note", detail)
	http.Redirect(w, r, caseURL(c, "")+"#latest", http.StatusSeeOther)
}

// recordMentions finds @handles (the part of someone's email before the @)
// and records a mention for each active teammate named.
func (a *App) recordMentions(ctx context.Context, caseID, noteID int64, body string, author int64) []string {
	people, err := a.people(ctx, true)
	if err != nil {
		return nil
	}
	byHandle := map[string]Person{}
	for _, p := range people {
		byHandle[p.Handle()] = p
	}
	var names []string
	seen := map[int64]bool{}
	for _, m := range mentionRe.FindAllStringSubmatch(body, -1) {
		p, ok := byHandle[strings.ToLower(strings.TrimRight(m[1], "."))]
		if !ok || seen[p.ID] || p.ID == author {
			continue
		}
		seen[p.ID] = true
		a.db().ExecContext(ctx, `INSERT INTO mentions (note_id, case_id, user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, noteID, caseID, p.ID)
		a.db().ExecContext(ctx, `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, caseID, p.ID)
		names = append(names, p.Display())
	}
	return names
}

func (a *App) notePin(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var pinned bool
	err := a.db().QueryRowContext(r.Context(), `UPDATE notes SET pinned = NOT pinned WHERE id=$1 AND case_id=$2 RETURNING pinned`, formID(r.PathValue("id")), c.ID).Scan(&pinned)
	if err == nil {
		a.event(r.Context(), c.ID, u.ID, map[bool]string{true: "pinned", false: "unpinned"}[pinned], "note #"+r.PathValue("id"))
	}
	http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
}

func (a *App) tagAdd(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	for _, t := range strings.Split(r.FormValue("tag"), ",") {
		if t = normTag(t); t != "" {
			a.db().ExecContext(r.Context(), `INSERT INTO case_tags VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, t)
			a.event(r.Context(), c.ID, u.ID, "tagged", t)
		}
	}
	http.Redirect(w, r, caseURL(c, r.FormValue("tab")), http.StatusSeeOther)
}

func (a *App) tagRemove(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	t := r.FormValue("tag")
	if res, _ := a.db().ExecContext(r.Context(), `DELETE FROM case_tags WHERE case_id=$1 AND tag=$2`, c.ID, t); res != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			a.event(r.Context(), c.ID, u.ID, "untagged", t)
		}
	}
	http.Redirect(w, r, caseURL(c, r.FormValue("tab")), http.StatusSeeOther)
}

func (a *App) linkAdd(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	other, err := a.loadCase(r.Context(), strings.TrimSpace(r.FormValue("ref")), nil)
	if err != nil || other.ID == c.ID {
		flashErr(w, "No other case has that reference.")
		http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
		return
	}
	note := clip(r.FormValue("note"), 300)
	tx, err := a.db().BeginTx(r.Context(), nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	tx.Exec(`INSERT INTO case_links (case_id, other_id, note, added_by) VALUES ($1,$2,$3,$4) ON CONFLICT (case_id, other_id) DO UPDATE SET note=excluded.note`, c.ID, other.ID, note, u.ID)
	tx.Exec(`INSERT INTO case_links (case_id, other_id, note, added_by) VALUES ($1,$2,$3,$4) ON CONFLICT (case_id, other_id) DO UPDATE SET note=excluded.note`, other.ID, c.ID, note, u.ID)
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.event(r.Context(), c.ID, u.ID, "linked", other.Ref)
	a.event(r.Context(), other.ID, u.ID, "linked", c.Ref)
	flash(w, "Linked to "+other.Ref+".")
	http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
}

func (a *App) linkRemove(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	other, err := a.loadCase(r.Context(), r.FormValue("ref"), nil)
	if err == nil {
		a.db().ExecContext(r.Context(), `DELETE FROM case_links WHERE (case_id=$1 AND other_id=$2) OR (case_id=$2 AND other_id=$1)`, c.ID, other.ID)
		a.event(r.Context(), c.ID, u.ID, "unlinked", other.Ref)
		a.event(r.Context(), other.ID, u.ID, "unlinked", c.Ref)
	}
	http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
}

func (a *App) decisions(ctx context.Context, caseID int64) []Decision {
	rows, err := a.db().QueryContext(ctx, `SELECT d.id, `+who("u")+`, d.category, d.rationale, d.created_at FROM decisions d
		LEFT JOIN users u ON u.id=d.author_id WHERE d.case_id=$1 ORDER BY d.created_at`, caseID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Decision
	for rows.Next() {
		var d Decision
		rows.Scan(&d.ID, &d.Author, &d.Category, &d.Rationale, &d.CreatedAt)
		out = append(out, d)
	}
	return out
}

func (a *App) decisionCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	cat := r.FormValue("category")
	rationale := clip(r.FormValue("rationale"), 20000)
	if !oneOf(cat, decisionCategories) || rationale == "" {
		flashErr(w, "Choose a category and explain the decision.")
	} else {
		var did int64
		a.db().QueryRowContext(r.Context(), `INSERT INTO decisions (case_id, author_id, category, rationale) VALUES ($1,$2,$3,$4) RETURNING id`, c.ID, u.ID, cat, rationale).Scan(&did)
		var cited []string
		for _, lid := range r.Form["cite"] {
			var title string
			var ver int
			if a.db().QueryRowContext(r.Context(), `SELECT l.title, l.version FROM library l JOIN case_library cl ON cl.library_id=l.id AND cl.case_id=$2 WHERE l.id=$1`,
				formID(lid), c.ID).Scan(&title, &ver) == nil {
				a.db().ExecContext(r.Context(), `INSERT INTO decision_citations (decision_id, library_id, version) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, did, formID(lid), ver)
				cited = append(cited, fmt.Sprintf("%s v%d", title, ver))
			}
		}
		detail := cat + ": " + clip(rationale, 120)
		if len(cited) > 0 {
			detail += " (cites " + strings.Join(cited, ", ") + ")"
		}
		a.event(r.Context(), c.ID, u.ID, "decision", detail)
		flash(w, "Decision recorded.")
		if rv := formID(r.FormValue("reviewer")); rv > 0 && did > 0 {
			r.SetPathValue("id", fmt.Sprint(did))
			a.reviewRequest(w, r, u)
			return
		}
	}
	http.Redirect(w, r, caseURL(c, "decisions"), http.StatusSeeOther)
}

func (a *App) caseClose(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	outcome := r.FormValue("outcome")
	if !oneOf(outcome, outcomes) {
		flashErr(w, "Choose an outcome to close the case.")
		http.Redirect(w, r, caseURL(c, "decisions"), http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	a.db().ExecContext(ctx, `UPDATE cases SET status='closed', outcome=$1, closed_at=now(), version=version+1, updated_at=now() WHERE id=$2`, outcome, c.ID)
	if reason := clip(r.FormValue("reason"), 20000); reason != "" {
		a.db().ExecContext(ctx, `INSERT INTO decisions (case_id, author_id, category, rationale) VALUES ($1,$2,'Closure',$3)`, c.ID, u.ID, outcome+". "+reason)
	}
	a.event(ctx, c.ID, u.ID, "closed", outcome)
	a.sorterTeach(ctx, "", c.ID, "report", "closed", true)
	flash(w, c.Ref+" closed: "+outcome+".")
	back(w, r, caseURL(c, "decisions"))
}

func (a *App) caseReopen(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	reason := clip(r.FormValue("reason"), 2000)
	a.db().ExecContext(r.Context(), `UPDATE cases SET status='investigating', closed_at=NULL, version=version+1, updated_at=now() WHERE id=$1`, c.ID)
	a.event(r.Context(), c.ID, u.ID, "reopened", reason)
	flash(w, c.Ref+" reopened.")
	http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
}

func jsonMap(raw []byte) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		json.Unmarshal(raw, &m)
	}
	return m
}

var _ = sql.ErrNoRows

// ConflictField is one case field where your edit and the saved value differ.
type ConflictField struct {
	Name, Label, Yours, Saved, YoursShow, SavedShow string
	Long                                            bool
}

// renderConflict shows each field where your unsaved edit differs from what
// someone else saved, so you choose field by field instead of overwriting.
func (a *App) renderConflict(w http.ResponseWriter, r *http.Request, u *User, c *Case) {
	person := func(id string) string {
		if n := formID(id); n > 0 {
			return a.personName(r.Context(), n)
		}
		return "Unassigned"
	}
	fields := []ConflictField{
		{Name: "title", Label: "Title", Yours: r.FormValue("title"), Saved: c.Title},
		{Name: "status", Label: "Status", Yours: r.FormValue("status"), Saved: c.Status},
		{Name: "priority", Label: "Priority", Yours: r.FormValue("priority"), Saved: c.Priority},
		{Name: "assignee", Label: "Owner", Yours: r.FormValue("assignee"), Saved: fmt.Sprint(map[bool]any{true: c.AssigneeID, false: ""}[c.AssigneeID > 0])},
		{Name: "due_on", Label: "Due date", Yours: r.FormValue("due_on"), Saved: c.DueOn},
		{Name: "target", Label: "Target", Yours: r.FormValue("target"), Saved: c.Target},
		{Name: "reporter", Label: "Reported by", Yours: r.FormValue("reporter"), Saved: c.Reporter},
		{Name: "summary", Label: "Summary", Yours: r.FormValue("summary"), Saved: c.Summary, Long: true},
	}
	var diff, same []ConflictField
	for _, f := range fields {
		f.YoursShow, f.SavedShow = f.Yours, f.Saved
		if f.Name == "assignee" {
			f.YoursShow, f.SavedShow = person(f.Yours), person(f.Saved)
		}
		if strings.TrimSpace(f.Yours) == strings.TrimSpace(f.Saved) {
			same = append(same, f)
		} else {
			diff = append(diff, f)
		}
	}
	var changedBy string
	var at time.Time
	a.db().QueryRowContext(r.Context(), `SELECT `+who("u")+`, e.created_at FROM events e LEFT JOIN users u ON u.id=e.actor_id
		WHERE e.case_id=$1 AND e.action IN ('updated','assigned','closed','reopened','transferred') ORDER BY e.id DESC LIMIT 1`, c.ID).Scan(&changedBy, &at)
	a.renderCode(w, r, u, http.StatusConflict, "conflict", "Review changes · "+c.Ref, map[string]any{"Section": "cases", "Case": c, "Diff": diff, "Same": same,
		"ChangedBy": changedBy, "At": at, "Tab": r.FormValue("tab")})
}

// inboxKindsInUse lists the kinds of watched inbox that have opened cases.
func (a *App) inboxKindsInUse(ctx context.Context) []string {
	var out []string
	rows, err := a.db().QueryContext(ctx, `SELECT DISTINCT inbox_kind FROM cases WHERE inbox_kind <> '' ORDER BY 1`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		rows.Scan(&k)
		out = append(out, k)
	}
	return out
}
