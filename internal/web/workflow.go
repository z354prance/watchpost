package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/lib/pq"
)

func (a *App) followups(ctx context.Context, where string, args ...any) []Followup {
	rows, err := a.db().QueryContext(ctx, `SELECT f.id, f.case_id, c.ref, c.title, f.title, f.due_on::text, COALESCE(f.assignee_id, c.assignee_id, 0),
		COALESCE(`+who("fa")+`, ''), f.done_at, COALESCE(`+who("db")+`,''), `+who("cb")+`
		FROM followups f JOIN cases c ON c.id=f.case_id
		LEFT JOIN users fa ON fa.id=COALESCE(f.assignee_id, c.assignee_id)
		LEFT JOIN users db ON db.id=f.done_by LEFT JOIN users cb ON cb.id=f.created_by `+where, args...)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Followup
	for rows.Next() {
		var f Followup
		var done sql.NullTime
		rows.Scan(&f.ID, &f.CaseID, &f.CaseRef, &f.CaseTitle, &f.Title, &f.DueOn, &f.AssigneeID, &f.Assignee, &done, &f.DoneBy, &f.CreatedBy)
		f.DoneAt = nullTime(done)
		if f.AssigneeID == 0 {
			f.Assignee = ""
		}
		out = append(out, f)
	}
	return out
}

func (a *App) followupCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	title := clip(r.FormValue("title"), 300)
	due := r.FormValue("due_on")
	if _, err := time.Parse("2006-01-02", due); err != nil || title == "" {
		flashErr(w, "A follow-up needs a description and a date.")
		back(w, r, caseURL(c, ""))
		return
	}
	var assignee any
	if id := formID(r.FormValue("assignee")); id > 0 {
		assignee = id
	}
	a.db().ExecContext(r.Context(), `INSERT INTO followups (case_id, title, due_on, assignee_id, created_by) VALUES ($1,$2,$3,$4,$5)`, c.ID, title, due, assignee, u.ID)
	a.event(r.Context(), c.ID, u.ID, "follow-up scheduled", title+" · "+due)
	flash(w, "Follow-up scheduled for "+due+".")
	back(w, r, caseURL(c, ""))
}

func (a *App) followupDone(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var title string
	err := a.db().QueryRowContext(r.Context(), `UPDATE followups SET done_at=now(), done_by=$1 WHERE id=$2 AND case_id=$3 AND done_at IS NULL RETURNING title`,
		u.ID, formID(r.PathValue("id")), c.ID).Scan(&title)
	if err == nil {
		a.event(r.Context(), c.ID, u.ID, "follow-up done", title)
	}
	back(w, r, caseURL(c, ""))
}

func (a *App) escalations(ctx context.Context, where string, args ...any) []Escalation {
	rows, err := a.db().QueryContext(ctx, `SELECT e.id, c.ref, c.title, `+who("rb")+`, COALESCE(`+who("tu")+`,''), COALESCE(e.to_user_id,0),
		e.reason, e.status, e.resolution, COALESCE(`+who("sb")+`,''), e.created_at, e.resolved_at
		FROM escalations e JOIN cases c ON c.id=e.case_id LEFT JOIN users rb ON rb.id=e.raised_by
		LEFT JOIN users tu ON tu.id=e.to_user_id LEFT JOIN users sb ON sb.id=e.resolved_by `+where, args...)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Escalation
	for rows.Next() {
		var e Escalation
		var res sql.NullTime
		rows.Scan(&e.ID, &e.CaseRef, &e.CaseTitle, &e.RaisedBy, &e.To, &e.ToID, &e.Reason, &e.Status, &e.Resolution, &e.ResolvedBy, &e.CreatedAt, &res)
		if e.ToID == 0 {
			e.To = ""
		}
		e.ResolvedAt = nullTime(res)
		out = append(out, e)
	}
	return out
}

func (a *App) escalationCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	reason := clip(r.FormValue("reason"), 5000)
	if reason == "" {
		flashErr(w, "Say why this needs escalating.")
		http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
		return
	}
	var to any
	toName := "administrators"
	if id := formID(r.FormValue("to")); id > 0 {
		to = id
		toName = a.personName(r.Context(), id)
		a.db().ExecContext(r.Context(), `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, id)
	}
	a.db().ExecContext(r.Context(), `INSERT INTO escalations (case_id, raised_by, to_user_id, reason) VALUES ($1,$2,$3,$4)`, c.ID, u.ID, to, reason)
	a.event(r.Context(), c.ID, u.ID, "escalated", "to "+toName+": "+clip(reason, 120))
	flash(w, "Escalated to "+toName+".")
	http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
}

func (a *App) escalationResolve(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	resolution := clip(r.FormValue("resolution"), 5000)
	if resolution == "" {
		flashErr(w, "Add a short resolution note.")
		back(w, r, caseURL(c, ""))
		return
	}
	res, _ := a.db().ExecContext(r.Context(), `UPDATE escalations SET status='resolved', resolution=$1, resolved_by=$2, resolved_at=now()
		WHERE id=$3 AND case_id=$4 AND status='open' AND (to_user_id=$2 OR raised_by=$2 OR $5 OR to_user_id IS NULL)`,
		resolution, u.ID, formID(r.PathValue("id")), c.ID, u.IsAdmin())
	if n, _ := res.RowsAffected(); n > 0 {
		a.event(r.Context(), c.ID, u.ID, "escalation resolved", clip(resolution, 120))
		flash(w, "Escalation resolved.")
	} else {
		flashErr(w, "Only the person it was sent to, the person who raised it, or an administrator can resolve this escalation.")
	}
	back(w, r, caseURL(c, ""))
}

type MentionItem struct {
	CaseRef   string
	CaseTitle string
	Author    string
	Body      string
	CreatedAt time.Time
}

// HomeRow is one case in a My work queue.
type HomeRow struct {
	Case
	LastSent *time.Time
	Claim    bool
	Next     string // the next step, in plain words
}

// ICANNRound reads the round from the case's tags, for its label.
func (r HomeRow) ICANNLabel() string {
	for i := 1; i <= 4; i++ {
		if hasTag(&r.Case, fmt.Sprintf("icann-round-%d", i)) {
			return icannRoundName(i)
		}
	}
	if hasTag(&r.Case, "icann-notice") {
		return "notice"
	}
	return ""
}

type WatchItem struct {
	CaseRef   string
	CaseTitle string
	Status    string
	Actor     string
	Action    string
	Detail    string
	At        time.Time
}

func (a *App) myWork(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	data := map[string]any{"Section": "home"}
	today := a.today()
	week := time.Now().In(a.tz).AddDate(0, 0, 7).Format("2006-01-02")
	data["DueFollowups"] = a.followups(ctx, `WHERE f.done_at IS NULL AND c.status<>'closed' AND COALESCE(f.assignee_id, c.assignee_id)=$1 AND f.due_on <= $2
		ORDER BY f.due_on LIMIT 50`, u.ID, week)
	data["Escalations"] = a.escalations(ctx, `WHERE e.status='open' AND (e.to_user_id=$1 OR e.raised_by=$1 OR (e.to_user_id IS NULL AND $2)) ORDER BY e.created_at`, u.ID, u.IsAdmin())
	myCases, _ := a.queryCases(ctx, ` WHERE c.status<>'closed' AND c.assignee_id=$1 ORDER BY CASE c.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, c.due_on NULLS LAST, c.updated_at DESC LIMIT 50`, u.ID)
	data["MyCases"] = myCases
	unassigned, _ := a.queryCases(ctx, ` WHERE c.status<>'closed' AND c.assignee_id IS NULL ORDER BY CASE c.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, c.created_at LIMIT 20`)
	data["Unassigned"] = unassigned

	var mentions []MentionItem
	if rows, err := a.db().QueryContext(ctx, `SELECT c.ref, c.title, `+who("u")+`, n.body, n.created_at FROM mentions m
		JOIN notes n ON n.id=m.note_id JOIN cases c ON c.id=m.case_id LEFT JOIN users u ON u.id=n.author_id
		WHERE m.user_id=$1 AND m.read_at IS NULL ORDER BY n.created_at DESC LIMIT 30`, u.ID); err == nil {
		for rows.Next() {
			var m MentionItem
			rows.Scan(&m.CaseRef, &m.CaseTitle, &m.Author, &m.Body, &m.CreatedAt)
			mentions = append(mentions, m)
		}
		rows.Close()
	}
	data["Mentions"] = mentions

	var watch []WatchItem
	if rows, err := a.db().QueryContext(ctx, `SELECT c.ref, c.title, c.status, `+who("u")+`, e.action, e.detail, e.created_at
		FROM events e JOIN watches w ON w.case_id=e.case_id AND w.user_id=$1 JOIN cases c ON c.id=e.case_id LEFT JOIN users u ON u.id=e.actor_id
		WHERE e.actor_id IS DISTINCT FROM $1 AND e.created_at > now() - interval '14 days' ORDER BY e.created_at DESC LIMIT 25`, u.ID); err == nil {
		for rows.Next() {
			var wi WatchItem
			rows.Scan(&wi.CaseRef, &wi.CaseTitle, &wi.Status, &wi.Actor, &wi.Action, &wi.Detail, &wi.At)
			watch = append(watch, wi)
		}
		rows.Close()
	}
	data["Watch"] = watch
	data["Reviews"] = a.reviews(ctx, `WHERE r.status='requested' AND r.reviewer_id=$1 ORDER BY r.created_at`, u.ID)
	data["GroupQueue"], _ = a.queryCases(ctx, ` WHERE c.status<>'closed' AND c.assignee_id IS NULL AND c.group_id IN (SELECT group_id FROM group_members WHERE user_id=$1)
		ORDER BY c.created_at LIMIT 20`, u.ID)
	data["Away"] = a.awayMap(ctx)

	// AbuseDesk-style queues: case rows with priority bars and report status.
	attention, _ := a.queryCases(ctx, ` WHERE c.status<>'closed' AND (c.assignee_id=$1 OR c.assignee_id IS NULL)
		AND (c.priority='urgent' OR (c.due_on IS NOT NULL AND c.due_on <= $2))
		ORDER BY c.due_on NULLS LAST, CASE c.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 ELSE 2 END LIMIT 30`, u.ID, today)
	waiting, _ := a.queryCases(ctx, ` WHERE c.status='waiting' AND c.assignee_id=$1 ORDER BY c.updated_at LIMIT 30`, u.ID)
	ids := []int64{}
	for _, l := range [][]*Case{attention, waiting, myCases, unassigned} {
		for _, c := range l {
			ids = append(ids, c.ID)
		}
	}
	sent := map[int64]time.Time{}
	if rows, err := a.db().QueryContext(ctx, `SELECT case_id, max(sent_at) FROM letters WHERE status='sent' AND case_id = ANY($1) GROUP BY case_id`, pq.Array(ids)); err == nil {
		for rows.Next() {
			var id int64
			var t time.Time
			if rows.Scan(&id, &t) == nil {
				sent[id] = t
			}
		}
		rows.Close()
	}
	facts := a.caseFactsFor(ctx, ids)
	snoozed := 0
	toRows := func(cs []*Case) []HomeRow {
		out := make([]HomeRow, 0, len(cs))
		for _, c := range cs {
			if c.SnoozedUntil > today {
				snoozed++
				continue // snoozed: back on My work on its date
			}
			hr := HomeRow{Case: *c, Claim: c.AssigneeID == 0, Next: nextStep(c, facts[c.ID], today)}
			if t, ok := sent[c.ID]; ok {
				hr.LastSent = &t
			}
			out = append(out, hr)
		}
		return out
	}
	data["AttentionRows"] = toRows(attention)
	data["WaitingRows"] = toRows(waiting)
	data["MyRows"] = toRows(myCases)
	data["UnassignedRows"] = toRows(unassigned)
	a.db().QueryRowContext(ctx, `SELECT count(*) FROM cases WHERE status<>'closed' AND snoozed_until > $2 AND (assignee_id=$1 OR assignee_id IS NULL)`, u.ID, today).Scan(&snoozed)
	data["Snoozed"] = snoozed
	var agenda struct{ Overdue, Today, Upcoming int }
	for _, f := range data["DueFollowups"].([]Followup) {
		switch {
		case f.DueOn < today:
			agenda.Overdue++
		case f.DueOn == today:
			agenda.Today++
		default:
			agenda.Upcoming++
		}
	}
	data["Agenda"] = agenda
	data["InboxCount"] = len(mentions) + len(data["Reviews"].([]Review))
	data["EscalationCount"] = len(data["Escalations"].([]Escalation))
	data["WatchCount"] = len(watch)
	view := r.URL.Query().Get("view")
	if !oneOf(view, []string{"inbox", "escalations", "following"}) {
		view = "overview"
	}
	data["View"] = view

	var stats struct{ Open, Mine, Unassigned, Overdue, Urgent int }
	a.db().QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE status<>'closed'),
		count(*) FILTER (WHERE status<>'closed' AND assignee_id=$1),
		count(*) FILTER (WHERE status<>'closed' AND assignee_id IS NULL),
		count(*) FILTER (WHERE status<>'closed' AND due_on < $2),
		count(*) FILTER (WHERE status<>'closed' AND priority='urgent') FROM cases`, u.ID, today).
		Scan(&stats.Open, &stats.Mine, &stats.Unassigned, &stats.Overdue, &stats.Urgent)
	data["Stats"] = stats
	// The day's picture: counts, what appears taken down, the team's load.
	var top struct{ Overdue, Today, ICANN int }
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE due_on < $2 AND (snoozed_until IS NULL OR snoozed_until <= $2)), count(*) FILTER (WHERE due_on = $2 AND (snoozed_until IS NULL OR snoozed_until <= $2)),
		count(*) FILTER (WHERE EXISTS (SELECT 1 FROM case_tags t WHERE t.case_id=c.id AND t.tag='icann-notice'))
		FROM cases c WHERE status<>'closed' AND (assignee_id=$1 OR assignee_id IS NULL)`, u.ID, today).Scan(&top.Overdue, &top.Today, &top.ICANN)
	data["Top"] = top
	data["TakenDown"] = a.appearTakenDown(ctx, u.ID)
	data["MailWaiting"] = a.reviewWaiting(ctx)
	var mailInfo struct{ ICANN, LE int }
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE request_type='icann_notice'), count(*) FILTER (WHERE request_type='law_enforcement')
		FROM mail_review WHERE status='waiting' AND NOT junk`).Scan(&mailInfo.ICANN, &mailInfo.LE)
	data["MailInfo"] = mailInfo
	data["Team"], data["TeamUnassigned"] = a.teamToday(ctx)
	data["Campaigns"] = a.campaigns(ctx, `WHERE k.closed_at IS NULL ORDER BY k.created_at DESC LIMIT 5`)
	data["CampaignSuggestions"] = a.campaignSuggestions(ctx, 3)
	now := time.Now().In(a.tz)
	greet := "Good morning"
	switch h := now.Hour(); {
	case h >= 17:
		greet = "Good evening"
	case h >= 12:
		greet = "Good afternoon"
	}
	data["Greeting"] = greet + ", " + firstName(u)
	data["TodayLong"] = now.Format("Monday, January 2")
	a.render(w, r, u, "home", "My work", data)
}

func (a *App) mentionsRead(w http.ResponseWriter, r *http.Request, u *User) {
	a.db().ExecContext(r.Context(), `UPDATE mentions SET read_at=now() WHERE user_id=$1 AND read_at IS NULL`, u.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type CalDay struct {
	Date      string
	Day       int
	InMonth   bool
	Today     bool
	Followups []Followup
	Deadlines []*Case
}

func (a *App) calendar(w http.ResponseWriter, r *http.Request, u *User) {
	now := time.Now().In(a.tz)
	month, err := time.ParseInLocation("2006-01", r.URL.Query().Get("m"), a.tz)
	if err != nil {
		month = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, a.tz)
	}
	mine := r.URL.Query().Get("who") != "all"
	start := month.AddDate(0, 0, -int(month.Weekday()))
	end := start.AddDate(0, 0, 42)
	ctx := r.Context()
	filter := ""
	args := []any{start.Format("2006-01-02"), end.Format("2006-01-02")}
	if mine {
		filter = " AND COALESCE(f.assignee_id, c.assignee_id)=$3"
		args = append(args, u.ID)
	}
	fus := a.followups(ctx, `WHERE f.done_at IS NULL AND c.status<>'closed' AND f.due_on >= $1 AND f.due_on < $2`+filter+` ORDER BY f.due_on`, args...)
	cfilter := ""
	if mine {
		cfilter = " AND c.assignee_id=$3"
	}
	deadlines, _ := a.queryCases(ctx, ` WHERE c.status<>'closed' AND c.due_on >= $1 AND c.due_on < $2`+cfilter+` ORDER BY c.due_on`, args...)
	days := make([]CalDay, 42)
	idx := map[string]int{}
	for i := range days {
		d := start.AddDate(0, 0, i)
		ds := d.Format("2006-01-02")
		days[i] = CalDay{Date: ds, Day: d.Day(), InMonth: d.Month() == month.Month(), Today: ds == now.Format("2006-01-02")}
		idx[ds] = i
	}
	for _, f := range fus {
		if i, ok := idx[f.DueOn]; ok {
			days[i].Followups = append(days[i].Followups, f)
		}
	}
	for _, c := range deadlines {
		if i, ok := idx[c.DueOn]; ok {
			days[i].Deadlines = append(days[i].Deadlines, c)
		}
	}
	var weeks [][]CalDay
	for i := 0; i < 42; i += 7 {
		weeks = append(weeks, days[i:i+7])
	}
	overdue := a.followups(ctx, `WHERE f.done_at IS NULL AND c.status<>'closed' AND f.due_on < $1 AND ($2 = false OR COALESCE(f.assignee_id, c.assignee_id)=$3) ORDER BY f.due_on LIMIT 50`,
		now.Format("2006-01-02"), mine, u.ID)
	who := "mine"
	if !mine {
		who = "all"
	}
	a.render(w, r, u, "calendar", "Calendar", map[string]any{"Section": "home", "View": "calendar", "Weeks": weeks, "Month": month.Format("January 2006"),
		"Prev": month.AddDate(0, -1, 0).Format("2006-01"), "Next": month.AddDate(0, 1, 0).Format("2006-01"), "This": now.Format("2006-01"),
		"Cur": month.Format("2006-01"), "Who": who, "Overdue": overdue})
}
