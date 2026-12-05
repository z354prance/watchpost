package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

type Schedule struct {
	ID         int64
	Target     string
	Kinds      []string
	Frequency  string
	TimeOfDay  string
	Weekday    int
	NextRunAt  *time.Time
	Active     bool
	LastRunAt  *time.Time
	LastStatus string
	RunCount   int
	By         string
	CreatedAt  time.Time
}

var weekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// Describe is the schedule in plain words, e.g. "Every Monday at 9:00 AM".
func (s Schedule) Describe() string {
	t, _ := time.Parse("15:04", s.TimeOfDay)
	at := t.Format("3:04 PM")
	switch s.Frequency {
	case "daily":
		return "Every day at " + at
	case "weekly":
		if s.Weekday >= 0 && s.Weekday < 7 {
			return "Every " + weekdays[s.Weekday] + " at " + at
		}
	}
	return "Once"
}

func (s Schedule) KindNames() string {
	var out []string
	for _, k := range s.Kinds {
		out = append(out, map[string]string{"dns": "DNS", "rdap": "RDAP", "network": "network context", "reputation": "reputation", "contacts": "where to report"}[k])
	}
	return strings.Join(out, ", ")
}

// nextRun returns the next time after `after` that a recurring schedule
// fires, computed in the team time zone so it stays at the same local time
// across daylight-saving changes.
func nextRun(freq, hhmm string, weekday int, loc *time.Location, after time.Time) (time.Time, bool) {
	t, err := time.Parse("15:04", hhmm)
	if err != nil {
		return time.Time{}, false
	}
	local := after.In(loc)
	for i := 0; i <= 8; i++ {
		d := local.AddDate(0, 0, i)
		cand := time.Date(d.Year(), d.Month(), d.Day(), t.Hour(), t.Minute(), 0, 0, loc)
		if !cand.After(after) {
			continue
		}
		if freq == "daily" || (freq == "weekly" && int(cand.Weekday()) == weekday) {
			return cand, true
		}
	}
	return time.Time{}, false
}

func (a *App) schedules(ctx context.Context, caseID int64) []Schedule {
	rows, err := a.db().QueryContext(ctx, `SELECT s.id, s.target, s.kinds, s.frequency, s.time_of_day, COALESCE(s.weekday,-1), s.next_run_at, s.active,
		s.last_run_at, s.last_status, s.run_count, `+who("u")+`, s.created_at
		FROM collection_schedules s LEFT JOIN users u ON u.id=s.created_by WHERE s.case_id=$1 ORDER BY s.active DESC, s.next_run_at NULLS LAST, s.id`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Schedule
	for rows.Next() {
		var s Schedule
		var kinds string
		var next, last sql.NullTime
		rows.Scan(&s.ID, &s.Target, &kinds, &s.Frequency, &s.TimeOfDay, &s.Weekday, &next, &s.Active, &last, &s.LastStatus, &s.RunCount, &s.By, &s.CreatedAt)
		s.Kinds = strings.Split(kinds, ",")
		s.NextRunAt, s.LastRunAt = nullTime(next), nullTime(last)
		out = append(out, s)
	}
	return out
}

func (a *App) scheduleCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	dest := caseURL(c, "investigation") + "#schedules"
	fail := func(msg string) {
		flashErr(w, msg)
		http.Redirect(w, r, dest, http.StatusSeeOther)
	}
	var target investigate.Target
	var err error
	if raw := strings.TrimSpace(r.FormValue("target")); raw != "" {
		target, err = investigate.TargetFor("domain", raw)
	} else {
		target, err = investigate.TargetFor(c.Kind, c.Target)
	}
	if err != nil {
		fail(err.Error())
		return
	}
	if target.Kind == "ip" {
		if addr, _ := netip.ParseAddr(target.Value); !investigate.IsPublic(addr) {
			fail(target.Value + " is a private or reserved address; nothing to look up.")
			return
		}
	}
	var kinds []string
	for _, k := range r.Form["kind"] {
		if _, ok := lookupKinds[k]; ok && !((k == "network" || k == "reputation") && target.Kind != "ip") {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		fail("Choose at least one lookup that applies to " + target.Value + ".")
		return
	}
	freq := r.FormValue("frequency")
	hhmm := r.FormValue("time")
	if _, err := time.Parse("15:04", hhmm); err != nil {
		fail("Choose a time.")
		return
	}
	weekday := -1
	var next time.Time
	switch freq {
	case "once":
		day, err := time.ParseInLocation("2006-01-02 15:04", r.FormValue("date")+" "+hhmm, a.tz)
		if err != nil {
			fail("Choose a date for the one-time collection.")
			return
		}
		if !day.After(time.Now()) {
			fail("That time has already passed.")
			return
		}
		next = day
	case "daily", "weekly":
		if freq == "weekly" {
			weekday, err = strconv.Atoi(r.FormValue("weekday"))
			if err != nil || weekday < 0 || weekday > 6 {
				fail("Choose a day of the week.")
				return
			}
		}
		var ok bool
		if next, ok = nextRun(freq, hhmm, weekday, a.tz, time.Now()); !ok {
			fail("Could not work out the next run time.")
			return
		}
	default:
		fail("Choose how often to collect.")
		return
	}
	var count int
	a.db().QueryRowContext(r.Context(), `SELECT count(*) FROM collection_schedules WHERE case_id=$1 AND active`, c.ID).Scan(&count)
	if count >= 10 {
		fail("A case can have at most 10 active schedules. Pause or delete one first.")
		return
	}
	var wd any
	if weekday >= 0 {
		wd = weekday
	}
	if _, err := a.db().ExecContext(r.Context(), `INSERT INTO collection_schedules (case_id, target, kinds, frequency, time_of_day, weekday, next_run_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, c.ID, target.Value, strings.Join(kinds, ","), freq, hhmm, wd, next, u.ID); err != nil {
		a.fail(w, err)
		return
	}
	s := Schedule{Kinds: kinds, Frequency: freq, TimeOfDay: hhmm, Weekday: weekday}
	desc := s.Describe()
	if freq == "once" {
		desc = "Once on " + next.In(a.tz).Format("Jan 2, 2006 at 3:04 PM")
	}
	a.event(r.Context(), c.ID, u.ID, "collection scheduled", fmt.Sprintf("%s for %s · %s", s.KindNames(), target.Value, desc))
	flash(w, "Scheduled. Next run: "+next.In(a.tz).Format("Mon Jan 2, 3:04 PM")+" ("+a.tz.String()+").")
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (a *App) scheduleAction(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	id := formID(r.PathValue("id"))
	ctx := r.Context()
	var s Schedule
	var kinds string
	var next sql.NullTime
	err := a.db().QueryRowContext(ctx, `SELECT target, kinds, frequency, time_of_day, COALESCE(weekday,-1), next_run_at, active FROM collection_schedules
		WHERE id=$1 AND case_id=$2`, id, c.ID).Scan(&s.Target, &kinds, &s.Frequency, &s.TimeOfDay, &s.Weekday, &next, &s.Active)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	s.Kinds = strings.Split(kinds, ",")
	label := s.KindNames() + " for " + s.Target
	switch r.FormValue("action") {
	case "pause":
		a.db().ExecContext(ctx, `UPDATE collection_schedules SET active=false WHERE id=$1`, id)
		a.event(ctx, c.ID, u.ID, "schedule paused", label)
		flash(w, "Schedule paused.")
	case "resume":
		nr := next.Time
		if s.Frequency != "once" {
			nr, _ = nextRun(s.Frequency, s.TimeOfDay, s.Weekday, a.tz, time.Now())
		} else if !next.Valid || nr.Before(time.Now()) {
			flashErr(w, "That one-time collection's time has passed. Add a new schedule instead.")
			break
		}
		a.db().ExecContext(ctx, `UPDATE collection_schedules SET active=true, next_run_at=$1 WHERE id=$2`, nr, id)
		a.event(ctx, c.ID, u.ID, "schedule resumed", label)
		flash(w, "Schedule resumed. Next run: "+nr.In(a.tz).Format("Mon Jan 2, 3:04 PM")+".")
	case "run":
		if !a.cache.Allow(ctx, fmt.Sprintf("lookup:case:%d", c.ID), 40, time.Hour) {
			flashErr(w, "Too many lookups on this case in the last hour.")
			break
		}
		a.startLookupsFor(c.ID, s.Target, u.ID, s.Kinds, id)
		a.event(ctx, c.ID, u.ID, "scheduled collection run now", label)
		flash(w, "Collection started.")
	case "delete":
		a.db().ExecContext(ctx, `DELETE FROM collection_schedules WHERE id=$1`, id)
		a.event(ctx, c.ID, u.ID, "schedule deleted", label+" (past results kept)")
		flash(w, "Schedule deleted. Results it already collected stay on the case.")
	}
	http.Redirect(w, r, caseURL(c, "investigation")+"#schedules", http.StatusSeeOther)
}

// runScheduler checks for due schedules every 30 seconds. Rows are claimed
// with SKIP LOCKED, so with several replicas each run happens exactly once.
func (a *App) runScheduler(ctx context.Context) {
	defer a.bg.Done()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	var lastPurge time.Time
	indexed := false
	for {
		a.runDueSchedules(ctx)
		a.runDueTakedowns(ctx)
		a.runDueMailWatches(ctx)
		a.runDueReplyChecks(ctx)
		a.runDueSentChecks(ctx)
		if !indexed && a.db() != nil {
			indexed = true
			a.bg.Add(1)
			go func() { defer a.bg.Done(); a.backfillSubjectKeys(ctx); a.indexAll(ctx) }()
		}
		if time.Since(lastPurge) > time.Hour {
			a.purgeBin(ctx)
			lastPurge = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *App) runDueSchedules(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT s.id, s.case_id, s.target, s.kinds, s.frequency, s.time_of_day, COALESCE(s.weekday,-1),
		s.next_run_at, COALESCE(s.created_by,0), c.status FROM collection_schedules s JOIN cases c ON c.id=s.case_id
		WHERE s.active AND s.next_run_at <= now() ORDER BY s.next_run_at LIMIT 20 FOR UPDATE OF s SKIP LOCKED`)
	if err != nil {
		a.log.Printf("scheduler: %v", err)
		return
	}
	type due struct {
		id, caseID, by int64
		target, kinds  string
		freq, hhmm     string
		weekday        int
		at             time.Time
		status         string
	}
	var list []due
	for rows.Next() {
		var d due
		rows.Scan(&d.id, &d.caseID, &d.target, &d.kinds, &d.freq, &d.hhmm, &d.weekday, &d.at, &d.by, &d.status)
		list = append(list, d)
	}
	rows.Close()
	now := time.Now()
	type run struct {
		d   due
		msg string
	}
	var runs []run
	for _, d := range list {
		var next any
		active := true
		if d.freq == "once" {
			active = false
		} else if n, ok := nextRun(d.freq, d.hhmm, d.weekday, a.tz, now); ok {
			next = n
		} else {
			active = false
		}
		status := "Ran"
		if now.Sub(d.at) > 10*time.Minute {
			status = "Ran late (the app was not running at " + d.at.In(a.tz).Format("Jan 2 3:04 PM") + ")"
		}
		if d.status == "closed" {
			status = "Skipped: case closed"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE collection_schedules SET next_run_at=$1, active=$2, last_run_at=$3, last_status=$4,
			run_count=run_count+CASE WHEN $5 THEN 1 ELSE 0 END WHERE id=$6`, next, active, now, status, d.status != "closed", d.id); err != nil {
			a.log.Printf("scheduler update: %v", err)
			return
		}
		runs = append(runs, run{d, status})
	}
	if err := tx.Commit(); err != nil {
		return
	}
	for _, rn := range runs {
		if rn.d.status == "closed" {
			continue
		}
		kinds := strings.Split(rn.d.kinds, ",")
		a.startLookupsFor(rn.d.caseID, rn.d.target, rn.d.by, kinds, rn.d.id)
		a.event(ctx, rn.d.caseID, 0, "scheduled collection ran", fmt.Sprintf("%s for %s", Schedule{Kinds: kinds}.KindNames(), rn.d.target))
	}
}
