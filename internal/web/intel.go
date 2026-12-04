package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// ---- Indicators -------------------------------------------------------

type IndicatorRow struct {
	Kind, Value string
	Cases, Open int
	FirstSeen   time.Time
	LastCase    time.Time
	Refs        string
}

type IndicatorCase struct {
	Ref, Title, Status, Owner, Sources string
	FirstSeen                          time.Time
}

// indicatorFilter turns the page's query string into SQL conditions.
func indicatorFilter(q url.Values) (string, []any) {
	var where []string
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if k := q.Get("kind"); oneOf(k, indicatorKinds) {
		where = append(where, "ci.kind="+arg(k))
	}
	if s := investigate.Refang(strings.TrimSpace(q.Get("q"))); s != "" {
		where = append(where, "ci.value ILIKE "+arg("%"+strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(s), `\`, `\\`), "%", `\%`)+"%"))
	}
	if ref := strings.TrimSpace(q.Get("case")); ref != "" {
		where = append(where, "ci.case_id=(SELECT id FROM cases WHERE ref="+arg(strings.ToUpper(ref))+")")
	}
	if q.Get("open") == "1" {
		where = append(where, "c.status<>'closed'")
	}
	sql := ""
	if len(where) > 0 {
		sql = " WHERE " + strings.Join(where, " AND ")
	}
	having := ""
	if q.Get("shared") == "1" {
		having = " HAVING count(DISTINCT ci.case_id) > 1"
	}
	return sql + ` GROUP BY ci.kind, ci.value` + having, args
}

func (a *App) indicatorRows(ctx context.Context, q url.Values, limit int) ([]IndicatorRow, error) {
	where, args := indicatorFilter(q)
	rows, err := a.db().QueryContext(ctx, `SELECT ci.kind, ci.value, count(DISTINCT ci.case_id), count(DISTINCT ci.case_id) FILTER (WHERE c.status<>'closed'),
		min(ci.first_seen), max(c.created_at), string_agg(DISTINCT c.ref, ' ')
		FROM case_indicators ci JOIN cases c ON c.id=ci.case_id`+where+fmt.Sprintf(` ORDER BY count(DISTINCT ci.case_id) DESC, max(c.created_at) DESC LIMIT %d`, limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IndicatorRow
	for rows.Next() {
		var r IndicatorRow
		rows.Scan(&r.Kind, &r.Value, &r.Cases, &r.Open, &r.FirstSeen, &r.LastCase, &r.Refs)
		out = append(out, r)
	}
	return out, nil
}

func (a *App) indicatorsPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	q := r.URL.Query()
	data := map[string]any{"Section": "indicators", "Tab": "indicators", "Q": q, "Kinds": indicatorKinds, "RawQuery": r.URL.RawQuery}
	if kind, value := q.Get("kind"), q.Get("value"); value != "" && oneOf(kind, indicatorKinds) {
		rows, err := a.db().QueryContext(ctx, `SELECT c.ref, c.title, c.status, COALESCE(`+who("u")+`,''), ci.sources, ci.first_seen
			FROM case_indicators ci JOIN cases c ON c.id=ci.case_id LEFT JOIN users u ON u.id=c.assignee_id
			WHERE ci.kind=$1 AND ci.value=$2 ORDER BY c.created_at DESC LIMIT 300`, kind, value)
		if err != nil {
			a.fail(w, err)
			return
		}
		defer rows.Close()
		var list []IndicatorCase
		for rows.Next() {
			var c IndicatorCase
			rows.Scan(&c.Ref, &c.Title, &c.Status, &c.Owner, &c.Sources, &c.FirstSeen)
			list = append(list, c)
		}
		data["Detail"] = map[string]any{"Kind": kind, "Value": value, "Cases": list}
	}
	rows, err := a.indicatorRows(ctx, q, 500)
	if err != nil {
		a.fail(w, err)
		return
	}
	data["Rows"] = rows
	var total int
	a.db().QueryRowContext(ctx, `SELECT count(*) FROM (SELECT DISTINCT kind, value FROM case_indicators ci JOIN cases c ON c.id=ci.case_id) x`).Scan(&total)
	data["Total"] = total
	a.render(w, r, u, "indicators", "Indicators", data)
}

// csvSafe stops spreadsheet programs from treating a value as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (a *App) indicatorsCSV(w http.ResponseWriter, r *http.Request, u *User) {
	rows, err := a.indicatorRows(r.Context(), r.URL.Query(), 50000)
	if err != nil {
		a.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="watchpost-indicators-%s.csv"`, time.Now().In(a.tz).Format("2006-01-02")))
	cw := csv.NewWriter(w)
	cw.Write([]string{"type", "value", "cases", "open_cases", "case_refs", "first_seen"})
	for _, r := range rows {
		cw.Write([]string{r.Kind, csvSafe(r.Value), fmt.Sprint(r.Cases), fmt.Sprint(r.Open), r.Refs, r.FirstSeen.UTC().Format(time.RFC3339)})
	}
	cw.Flush()
	a.event(r.Context(), 0, u.ID, "indicators exported", fmt.Sprintf("%d rows · %s", len(rows), r.URL.RawQuery))
}

// ---- Duplicate warning ------------------------------------------------

type DupMatch struct {
	Ref, Title, Status, Owner string
	Value, Why                string
	Closed                    *time.Time
}

// findDuplicates lists open (or recently closed) cases that already have
// the same target, or another name under the same registered domain.
func (a *App) findDuplicates(ctx context.Context, kind, target string) []DupMatch {
	if kind == "complaint" || strings.TrimSpace(target) == "" {
		return nil
	}
	s := newIndicatorSet()
	s.addTarget(kind, target, "")
	var exact [][2]string
	regs := map[string]bool{}
	for _, in := range s.list() {
		exact = append(exact, [2]string{in.Kind, in.Value})
		if in.Kind == "domain" {
			regs[investigate.RegistrableGuess(in.Value)] = true
		}
	}
	if len(exact) == 0 {
		return nil
	}
	var conds []string
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	for _, e := range exact {
		conds = append(conds, "(ci.kind="+arg(e[0])+" AND ci.value="+arg(e[1])+")")
	}
	for reg := range regs {
		conds = append(conds, "(ci.kind='domain' AND (ci.value="+arg(reg)+" OR ci.value LIKE "+arg("%."+strings.ReplaceAll(reg, "%", `\%`))+"))")
	}
	rows, err := a.db().QueryContext(ctx, `SELECT DISTINCT ON (c.id) c.ref, c.title, c.status, COALESCE(`+who("u")+`,''), ci.kind, ci.value, c.closed_at
		FROM case_indicators ci JOIN cases c ON c.id=ci.case_id LEFT JOIN users u ON u.id=c.assignee_id
		WHERE (`+strings.Join(conds, " OR ")+`) AND (c.status<>'closed' OR c.closed_at > now() - interval '30 days')
		ORDER BY c.id DESC, (ci.kind || ci.value) LIMIT 20`, args...)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	isExact := map[[2]string]bool{}
	for _, e := range exact {
		isExact[e] = true
	}
	var out []DupMatch
	for rows.Next() {
		var m DupMatch
		var k string
		var closed *time.Time
		rows.Scan(&m.Ref, &m.Title, &m.Status, &m.Owner, &k, &m.Value, &closed)
		m.Closed = closed
		if isExact[[2]string{k, m.Value}] {
			m.Why = "Same " + map[string]string{"domain": "domain", "ip": "IP address", "url": "URL", "email": "email address", "sha256": "file"}[k]
		} else {
			m.Why = "Same registered domain"
		}
		out = append(out, m)
	}
	return out
}

// caseCheck answers the New case form's live duplicate hint.
func (a *App) caseCheck(w http.ResponseWriter, r *http.Request, u *User) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	type item struct {
		Ref, Title, Status, Why string
	}
	list := []item{}
	for _, m := range a.findDuplicates(r.Context(), r.URL.Query().Get("kind"), clip(r.URL.Query().Get("target"), 2000)) {
		list = append(list, item{m.Ref, m.Title, m.Status, m.Why})
	}
	writeJSON(w, map[string]any{"matches": list})
}

// ---- Providers --------------------------------------------------------

type ProviderRow struct {
	Name                                 string
	Cases, Open, Reported, Tracked, Down int
	NoAction                             int
	MedianHours                          *float64
	LastCase                             time.Time
}

func (p ProviderRow) Rate() int {
	if p.Tracked == 0 {
		return -1
	}
	return p.Down * 100 / p.Tracked
}

func (a *App) providersPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	role := r.URL.Query().Get("role")
	if role != "network" {
		role = "registrar"
	}
	days := int(formID(r.URL.Query().Get("days")))
	if !containsInt([]int{90, 365}, days) {
		days = 0
	}
	period := ""
	if days > 0 {
		period = fmt.Sprintf(" AND c.created_at > now() - interval '%d days'", days)
	}
	rows, err := a.db().QueryContext(ctx, `WITH first_sent AS (SELECT case_id, min(sent_at) AS sent FROM letters WHERE status='sent' GROUP BY case_id)
		SELECT p.name, count(*), count(*) FILTER (WHERE c.status<>'closed'), count(fs.case_id),
			count(tw.case_id) FILTER (WHERE fs.case_id IS NOT NULL),
			count(tw.confirmed_at) FILTER (WHERE fs.case_id IS NOT NULL),
			count(*) FILTER (WHERE fs.sent < now() - interval '7 days' AND tw.case_id IS NOT NULL AND (tw.confirmed_at IS NULL OR tw.confirmed_at > fs.sent + interval '7 days')),
			percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM tw.confirmed_at - fs.sent)/3600) FILTER (WHERE tw.confirmed_at >= fs.sent),
			max(c.created_at)
		FROM case_providers p JOIN cases c ON c.id=p.case_id LEFT JOIN first_sent fs ON fs.case_id=c.id LEFT JOIN takedown_watches tw ON tw.case_id=c.id
		WHERE p.role=$1`+period+` GROUP BY p.name ORDER BY count(*) DESC, p.name LIMIT 300`, role)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer rows.Close()
	var list []ProviderRow
	for rows.Next() {
		var p ProviderRow
		rows.Scan(&p.Name, &p.Cases, &p.Open, &p.Reported, &p.Tracked, &p.Down, &p.NoAction, &p.MedianHours, &p.LastCase)
		list = append(list, p)
	}
	a.render(w, r, u, "providers", "Providers", map[string]any{"Section": "indicators", "Tab": "providers", "Role": role, "Days": days, "Rows": list})
}

// ---- Bulk actions -----------------------------------------------------

func (a *App) caseBulk(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	back := "/cases"
	if q := r.FormValue("return"); q != "" && !strings.ContainsAny(q, "\r\n") {
		back = "/cases?" + q
	}
	defer http.Redirect(w, r, back, http.StatusSeeOther)
	var ids []int64
	seen := map[int64]bool{}
	for _, v := range r.Form["ids"] {
		if id := formID(v); id > 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		flashErr(w, "Tick at least one case first.")
		return
	}
	if len(ids) > 300 {
		flashErr(w, "Bulk changes are limited to 300 cases at a time.")
		return
	}
	action := r.FormValue("action")
	var set, detail, eventAction string
	var val any
	switch action {
	case "assign":
		if v := r.FormValue("assignee"); v == "" {
			set, val, eventAction, detail = "assignee_id=NULL, status=CASE WHEN status='investigating' THEN 'new' ELSE status END", nil, "unassigned", ""
		} else {
			var name string
			if a.db().QueryRowContext(ctx, `SELECT `+who("u")+` FROM users u WHERE id=$1 AND active`, formID(v)).Scan(&name) != nil {
				flashErr(w, "Choose someone to assign the cases to.")
				return
			}
			set, val, eventAction, detail = "assignee_id=$2, status=CASE WHEN status='new' THEN 'investigating' ELSE status END", formID(v), "assigned", name
		}
	case "status":
		s := r.FormValue("status")
		if !oneOf(s, statuses) || s == "closed" {
			flashErr(w, "Choose a status. To close cases, use Close with an outcome.")
			return
		}
		set, val, eventAction, detail = "status=$2", s, "updated", "status → "+s
	case "group":
		if g := formID(r.FormValue("group")); g > 0 {
			set, val, eventAction, detail = "group_id=$2", g, "moved to group", a.groupName(ctx, g)
		} else {
			set, val, eventAction, detail = "group_id=NULL", nil, "removed from group", ""
		}
	case "close":
		o := r.FormValue("outcome")
		if !oneOf(o, outcomes) {
			flashErr(w, "Choose an outcome to close the cases.")
			return
		}
		set, val, eventAction, detail = "status='closed', outcome=$2, closed_at=now()", o, "closed", o
	case "tag":
		tag := normTag(r.FormValue("tag"))
		if tag == "" {
			flashErr(w, "Enter a tag to add.")
			return
		}
		n := 0
		for _, id := range ids {
			res, _ := a.db().ExecContext(ctx, `INSERT INTO case_tags SELECT id, $2 FROM cases WHERE id=$1 ON CONFLICT DO NOTHING`, id, tag)
			if k, _ := res.RowsAffected(); k > 0 {
				n++
				a.db().ExecContext(ctx, `UPDATE cases SET updated_at=now() WHERE id=$1`, id)
				a.event(ctx, id, u.ID, "tagged", tag+" (bulk)")
			}
		}
		flash(w, fmt.Sprintf("Tagged %d case(s) “%s”.", n, tag))
		return
	case "merge":
		a.bulkMerge(ctx, w, u, ids, r.FormValue("into"))
		return
	case "delete":
		// Administrators only: move the cases to the recycle bin, where they
		// can be restored for binDays days or removed for good.
		if !u.IsAdmin() {
			flashErr(w, "Only administrators can delete cases.")
			return
		}
		reason := clip(strings.TrimSpace(r.FormValue("reason")), 500)
		if reason == "" {
			reason = "Deleted in bulk"
		}
		var refs []string
		for _, id := range ids {
			var ref, title string
			if err := a.db().QueryRowContext(ctx, `UPDATE case_rows SET deleted_at=now(), deleted_by=$1, delete_reason=$2
				WHERE id=$3 AND deleted_at IS NULL RETURNING ref, title`, u.ID, reason, id).Scan(&ref, &title); err != nil {
				continue
			}
			refs = append(refs, ref)
			a.event(ctx, id, u.ID, "moved case to recycle bin", reason+" (bulk)")
		}
		if len(refs) > 0 {
			a.event(ctx, 0, u.ID, "moved case to recycle bin", fmt.Sprintf("%d case(s) in bulk: %s · %s", len(refs), clip(strings.Join(refs, ", "), 1500), reason))
		}
		flash(w, fmt.Sprintf("Moved %d case(s) to the recycle bin. Administrators can restore them for %d days, or empty the bin under Admin → Recycle bin to remove them for good.", len(refs), binDays))
		return
	default:
		flashErr(w, "Choose what to do with the selected cases.")
		return
	}
	n := 0
	if eventAction == "closed" {
		for _, id := range ids {
			a.sorterTeach(ctx, "", id, "report", "closed", true)
		}
	}
	for _, id := range ids {
		q := `UPDATE cases SET ` + set + `, version=version+1, updated_at=now() WHERE id=$1`
		args := []any{id}
		if strings.Contains(set, "$2") {
			args = append(args, val)
		}
		if action == "close" {
			q += ` AND status<>'closed'`
		}
		res, err := a.db().ExecContext(ctx, q, args...)
		if err != nil {
			a.log.Printf("bulk %s: %v", action, err)
			continue
		}
		if k, _ := res.RowsAffected(); k > 0 {
			n++
			a.event(ctx, id, u.ID, eventAction, strings.TrimSpace(detail+" (bulk)"))
		}
	}
	flash(w, fmt.Sprintf("Updated %d of %d selected case(s).", n, len(ids)))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
