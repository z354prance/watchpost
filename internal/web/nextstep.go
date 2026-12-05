package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/lib/pq"
)

// The next step for a case, in plain words: shown on My work and in the case
// header so nobody has to work out what a case is waiting for.

type caseFacts struct {
	Evidence, Decisions, LettersSent, Drafts int
	Takedown                                 string // tracking state: live, moved, down, confirmed, ""
	TakedownWhen                             *time.Time
}

func (a *App) caseFactsFor(ctx context.Context, ids []int64) map[int64]*caseFacts {
	out := map[int64]*caseFacts{}
	for _, id := range ids {
		out[id] = &caseFacts{}
	}
	if len(ids) == 0 {
		return out
	}
	rows, err := a.db().QueryContext(ctx, `SELECT c.id,
		(SELECT count(*) FROM files f WHERE f.case_id=c.id AND f.kind='evidence'),
		(SELECT count(*) FROM decisions d WHERE d.case_id=c.id),
		(SELECT count(*) FROM letters l WHERE l.case_id=c.id AND l.status='sent'),
		(SELECT count(*) FROM letters l WHERE l.case_id=c.id AND l.status='draft'),
		COALESCE((SELECT CASE WHEN t.stop_reason='confirmed' THEN 'confirmed' WHEN t.stopped_at IS NULL THEN t.state ELSE '' END FROM takedown_watches t WHERE t.case_id=c.id),''),
		(SELECT COALESCE(t.confirmed_at, t.last_check) FROM takedown_watches t WHERE t.case_id=c.id)
		FROM cases c WHERE c.id = ANY($1)`, pq.Array(ids))
	if err != nil {
		a.log.Printf("case facts: %v", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		f := &caseFacts{}
		if rows.Scan(&id, &f.Evidence, &f.Decisions, &f.LettersSent, &f.Drafts, &f.Takedown, &f.TakedownWhen) == nil {
			out[id] = f
		}
	}
	return out
}

func hasTag(c *Case, t string) bool {
	for _, x := range c.Tags {
		if x == t {
			return true
		}
	}
	return false
}

// nextStep says what the case is waiting for.
func nextStep(c *Case, f *caseFacts, today string) string {
	if f == nil {
		f = &caseFacts{}
	}
	if c.Status == "closed" {
		return ""
	}
	due := ""
	if c.DueOn != "" {
		due = " by " + c.DueOn
		if c.DueOn < today {
			due = " (overdue since " + c.DueOn + ")"
		}
	}
	switch {
	case f.Takedown == "confirmed":
		return "It appears taken down: confirm and close."
	case c.AssigneeID == 0:
		return "Take the case, or assign it."
	case hasTag(c, "icann-notice"):
		if f.LettersSent == 0 {
			return "Reply to ICANN Compliance" + due + "."
		}
		return "Reply sent to ICANN; watch for a follow-up notice."
	case hasTag(c, "law-enforcement"):
		if f.LettersSent == 0 {
			return "Respond to the law-enforcement request" + due + "."
		}
	case hasTag(c, "data-request") && f.LettersSent == 0:
		return "Answer the data request" + due + "."
	}
	isDomain := c.Kind == "domain" || c.Kind == "url"
	switch {
	case isDomain && f.Evidence == 0:
		return "Capture evidence (a screenshot) before acting."
	case f.Decisions == 0 && hasTag(c, "our-registrar"):
		return "Ours: decide whether to suspend, then record the decision" + due + "."
	case hasTag(c, "other-registrar") && f.LettersSent == 0:
		if f.Drafts > 0 {
			return "Send the drafted letter to the registrar."
		}
		return "Not our registrar: report it to the registrar or host."
	case f.Takedown == "moved":
		return "It moved to new hosting: check and report it to the new host."
	case f.LettersSent > 0 && (f.Takedown == "live" || f.Takedown == "pending"):
		return "Reported; waiting for the registrar or host (takedown tracking is on)."
	case f.Decisions == 0:
		return "Record a decision" + due + "."
	case c.Status == "waiting":
		return "Waiting on a reply."
	}
	return "Close the case with an outcome when it's done."
}

// TakedownRow is a case on My work's "Appear taken down" list.
type TakedownRow struct {
	Ref, Title, Target, State, Detail string
	When                              *time.Time
	AfterStatus                       string
}

func (a *App) appearTakenDown(ctx context.Context, userID int64) []TakedownRow {
	rows, err := a.db().QueryContext(ctx, `SELECT c.ref, c.title, t.target, CASE WHEN t.stop_reason='confirmed' THEN 'down' ELSE t.state END, t.detail,
		COALESCE(t.confirmed_at, t.last_check), COALESCE(h.status,'')
		FROM takedown_watches t JOIN cases c ON c.id=t.case_id
		LEFT JOIN hydra_captures h ON h.id=t.after_capture_id
		WHERE c.status<>'closed' AND t.reviewed_at IS NULL
		  AND ((t.stop_reason='confirmed') OR (t.stopped_at IS NULL AND t.state='moved'))
		  AND (c.assignee_id=$1 OR c.assignee_id IS NULL OR $2)
		ORDER BY COALESCE(t.confirmed_at, t.last_check) DESC LIMIT 30`, userID, true)
	if err != nil {
		a.log.Printf("appear taken down: %v", err)
		return nil
	}
	defer rows.Close()
	var out []TakedownRow
	for rows.Next() {
		var r TakedownRow
		if rows.Scan(&r.Ref, &r.Title, &r.Target, &r.State, &r.Detail, &r.When, &r.AfterStatus) == nil {
			out = append(out, r)
		}
	}
	return out
}

// TeamRow is one person's load on My work's "Team today" box.
type TeamRow struct {
	Name          string
	Open, Overdue int
	DueToday      int
	Away          bool
}

func (a *App) teamToday(ctx context.Context) ([]TeamRow, int) {
	today := a.today()
	rows, err := a.db().QueryContext(ctx, `SELECT `+who("u")+`, count(*), count(*) FILTER (WHERE c.due_on < $1), count(*) FILTER (WHERE c.due_on = $1),
		COALESCE(u.away_until >= $1::date, false)
		FROM cases c JOIN users u ON u.id=c.assignee_id WHERE c.status<>'closed'
		GROUP BY u.id, u.name, u.email, u.away_until ORDER BY count(*) DESC LIMIT 20`, today)
	var out []TeamRow
	if err == nil {
		for rows.Next() {
			var t TeamRow
			if rows.Scan(&t.Name, &t.Open, &t.Overdue, &t.DueToday, &t.Away) == nil {
				out = append(out, t)
			}
		}
		rows.Close()
	} else {
		a.log.Printf("team today: %v", err)
	}
	var unassigned int
	a.db().QueryRowContext(ctx, `SELECT count(*) FROM cases WHERE status<>'closed' AND assignee_id IS NULL`).Scan(&unassigned)
	return out, unassigned
}

// dueLabel is how a due date reads on My work.
func dueLabel(due, today string) string {
	switch {
	case due == "":
		return ""
	case due < today:
		return "overdue"
	case due == today:
		return "today"
	}
	return "due " + due
}

// firstName is how My work greets someone.
func firstName(u *User) string {
	if f := strings.Fields(u.Name); len(f) > 0 {
		return f[0]
	}
	name, _, _ := strings.Cut(u.Email, "@")
	return name
}

// NextAction is the case header's main button: whatever the next step is.
type NextAction struct {
	Label  string
	Href   string // a link, or
	Post   string // a form action (with Action as its "action" field)
	Action string
}

func nextAction(c *Case, f *caseFacts, registrar string) NextAction {
	base := "/cases/" + c.Ref
	if f == nil {
		f = &caseFacts{}
	}
	isDomain := c.Kind == "domain" || c.Kind == "url"
	switch {
	case c.Status == "closed":
		return NextAction{Label: "Reopen", Post: base + "/reopen"}
	case f.Takedown == "confirmed":
		return NextAction{Label: "Confirm & close", Post: base + "/takedown", Action: "close"}
	case c.AssigneeID == 0:
		return NextAction{Label: "Take this case", Post: base + "/claim"}
	case hasTag(c, "icann-notice") && f.LettersSent == 0:
		return NextAction{Label: "Reply to ICANN", Href: base + "?tab=correspondence#new-letter"}
	case (hasTag(c, "law-enforcement") || hasTag(c, "data-request") || hasTag(c, "legal-request")) && f.LettersSent == 0:
		return NextAction{Label: "Write the response", Href: base + "?tab=correspondence#new-letter"}
	case isDomain && f.Evidence == 0:
		return NextAction{Label: "Capture screenshot", Href: base + "?tab=evidence#capture"}
	case f.Decisions == 0 && hasTag(c, "our-registrar"):
		return NextAction{Label: "Record decision", Href: base + "#decisions"}
	case hasTag(c, "other-registrar") && f.LettersSent == 0:
		label := "Report to the registrar"
		if registrar != "" {
			label = "Write to " + clip(registrar, 30)
		}
		return NextAction{Label: label, Href: base + "?tab=correspondence#new-letter"}
	case f.Takedown == "moved":
		return NextAction{Label: "Report to the new host", Href: base + "?tab=correspondence#new-letter"}
	case f.Decisions == 0:
		return NextAction{Label: "Record decision", Href: base + "#decisions"}
	}
	return NextAction{Label: "Close the case", Href: base + "#close"}
}

// caseSet changes one field from the case header: title, status, priority,
// owner or due date.
func (a *App) caseSet(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	v := strings.TrimSpace(r.FormValue("value"))
	if r.FormValue("clear") == "1" {
		v = ""
	}
	var q, change string
	var arg any
	switch r.FormValue("field") {
	case "title":
		if v = clip(v, 200); v == "" || v == c.Title {
			break
		}
		q, arg, change = `title=$2`, v, "title → "+v
	case "status":
		if !oneOf(v, statuses) || v == "closed" || v == c.Status {
			break
		}
		q, arg, change = `status=$2`, v, "status "+c.Status+" → "+v
	case "priority":
		if !oneOf(v, priorities) || v == c.Priority {
			break
		}
		q, arg, change = `priority=$2`, v, "priority "+c.Priority+" → "+v
	case "due_on":
		if v != "" {
			if _, err := time.Parse("2006-01-02", v); err != nil {
				flashErr(w, "That isn't a valid date.")
				http.Redirect(w, r, caseURL(c, ""), http.StatusSeeOther)
				return
			}
		}
		if v == c.DueOn {
			break
		}
		if v == "" {
			q, arg, change = `due_on=$2`, nil, "due date → none"
		} else {
			q, arg, change = `due_on=$2::date`, v, "due date → "+v
		}
	case "assignee":
		id := formID(v)
		if id == c.AssigneeID {
			break
		}
		var who any
		if id > 0 {
			who = id
		}
		if _, err := a.db().ExecContext(ctx, `UPDATE cases SET assignee_id=$2, status=CASE WHEN status='new' AND $2::bigint IS NOT NULL THEN 'investigating' ELSE status END,
			version=version+1, updated_at=now() WHERE id=$1`, c.ID, who); err != nil {
			a.fail(w, err)
			return
		}
		name := "nobody"
		if id > 0 {
			name = a.personName(ctx, id)
			a.db().ExecContext(ctx, `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, id)
		}
		a.event(ctx, c.ID, u.ID, "assigned", name)
		flash(w, "Owner: "+name+".")
		back(w, r, caseURL(c, ""))
		return
	}
	if q != "" {
		if _, err := a.db().ExecContext(ctx, `UPDATE cases SET `+q+`, version=version+1, updated_at=now() WHERE id=$1`, c.ID, arg); err != nil {
			a.fail(w, err)
			return
		}
		a.event(ctx, c.ID, u.ID, "updated", change)
		flash(w, "Saved: "+change+".")
	}
	back(w, r, caseURL(c, ""))
}

// caseSnooze hides a case from My work until a date.
func (a *App) caseSnooze(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	now := time.Now().In(a.tz)
	until := ""
	switch v := r.FormValue("until"); v {
	case "tomorrow":
		until = addWorkingDays(now, 1).Format("2006-01-02")
	case "week":
		until = now.AddDate(0, 0, 7).Format("2006-01-02")
	case "", "off":
	default:
		if d, err := time.Parse("2006-01-02", v); err == nil && d.After(now) {
			until = v
		}
	}
	if until == "" {
		a.db().ExecContext(ctx, `UPDATE cases SET snoozed_until=NULL WHERE id=$1`, c.ID)
		a.event(ctx, c.ID, u.ID, "snooze", "ended")
		flash(w, c.Ref+" is back on My work.")
	} else {
		a.db().ExecContext(ctx, `UPDATE cases SET snoozed_until=$2::date WHERE id=$1`, c.ID, until)
		a.event(ctx, c.ID, u.ID, "snooze", "until "+until)
		flash(w, c.Ref+" snoozed until "+until+".")
	}
	back(w, r, caseURL(c, ""))
}
