package web

import (
	"context"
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
