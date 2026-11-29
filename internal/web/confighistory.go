package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"
)

// snapshotRow captures one row as a map for before/after comparisons.
func (a *App) snapshotRow(ctx context.Context, query string, args ...any) map[string]any {
	if len(args) > 0 {
		if id, ok := args[0].(int64); ok && id == 0 {
			return nil
		}
	}
	rows, err := a.db().QueryContext(ctx, query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	if !rows.Next() {
		return nil
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	rows.Scan(ptrs...)
	out := map[string]any{}
	for i, c := range cols {
		switch v := vals[i].(type) {
		case []byte:
			var j any
			if json.Unmarshal(v, &j) == nil {
				out[c] = j
			} else {
				out[c] = string(v)
			}
		default:
			out[c] = v
		}
	}
	return out
}

// configChange records who changed a shared setting and what it was before
// and after. Secrets are never passed in.
func (a *App) configChange(ctx context.Context, u *User, area, item string, before, after any) {
	b, _ := json.Marshal(before)
	af, _ := json.Marshal(after)
	if before == nil {
		b = nil
	}
	if after == nil {
		af = nil
	}
	if string(b) == string(af) {
		return
	}
	a.db().ExecContext(ctx, `INSERT INTO config_changes (area, item, actor_id, actor_name, before, after) VALUES ($1,$2,$3,$4,$5,$6)`,
		area, clip(item, 200), u.ID, u.Display(), nullJSON(b), nullJSON(af))
	a.event(ctx, 0, u.ID, strings.ToLower(area)+" changed", item)
}

func nullJSON(b []byte) any {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	return b
}

type ConfigChange struct {
	ID        int64
	Area      string
	Item      string
	Actor     string
	Before    map[string]any
	After     map[string]any
	Fields    []FieldDiff
	CreatedAt time.Time
}

type FieldDiff struct {
	Field, Before, After string
}

func diffMaps(before, after map[string]any) []FieldDiff {
	seen := map[string]bool{}
	var out []FieldDiff
	add := func(k string) {
		if seen[k] {
			return
		}
		seen[k] = true
		b, a := fmtVal(before[k]), fmtVal(after[k])
		if b != a {
			out = append(out, FieldDiff{k, b, a})
		}
	}
	for k := range before {
		add(k)
	}
	for k := range after {
		add(k)
	}
	return out
}

func fmtVal(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (a *App) adminConfigHistory(w http.ResponseWriter, r *http.Request, u *User) {
	area := r.URL.Query().Get("area")
	q := `SELECT id, area, item, actor_name, before, after, created_at FROM config_changes`
	var args []any
	if area != "" {
		q += ` WHERE area=$1`
		args = append(args, area)
	}
	rows, err := a.db().QueryContext(r.Context(), q+` ORDER BY created_at DESC LIMIT 300`, args...)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer rows.Close()
	var list []ConfigChange
	for rows.Next() {
		var c ConfigChange
		var b, af []byte
		rows.Scan(&c.ID, &c.Area, &c.Item, &c.Actor, &b, &af, &c.CreatedAt)
		json.Unmarshal(b, &c.Before)
		json.Unmarshal(af, &c.After)
		c.Fields = diffMaps(c.Before, c.After)
		list = append(list, c)
	}
	var areas []string
	if ar, err := a.db().QueryContext(r.Context(), `SELECT DISTINCT area FROM config_changes ORDER BY area`); err == nil {
		for ar.Next() {
			var s string
			ar.Scan(&s)
			areas = append(areas, s)
		}
		ar.Close()
	}
	a.render(w, r, u, "admin_config", "Configuration history", map[string]any{"Section": "admin", "Admin": "config", "Changes": list, "Areas": areas, "Area": area})
}

// Activity archives: export activity older than a date to a gzip JSON file
// kept in the database, then remove those rows from the live history.
func (a *App) adminArchive(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	before, err := time.Parse("2006-01-02", r.FormValue("before"))
	if err != nil || before.After(time.Now().AddDate(0, 0, -90)) {
		flashErr(w, "Choose a date at least 90 days ago.")
		http.Redirect(w, r, "/admin/activity", http.StatusSeeOther)
		return
	}
	if r.FormValue("confirm") != "on" {
		flashErr(w, "Tick the box to confirm. Archived rows leave the live history and case exports.")
		http.Redirect(w, r, "/admin/activity", http.StatusSeeOther)
		return
	}
	rows, err := a.db().QueryContext(ctx, `SELECT e.id, COALESCE(c.ref,''), `+who("u")+`, e.action, e.detail, e.created_at FROM events e
		LEFT JOIN cases c ON c.id=e.case_id LEFT JOIN users u ON u.id=e.actor_id WHERE e.created_at < $1 ORDER BY e.id`, before)
	if err != nil {
		a.fail(w, err)
		return
	}
	var evs []Event
	var maxID int64
	for rows.Next() {
		var e Event
		rows.Scan(&e.ID, &e.CaseRef, &e.Actor, &e.Action, &e.Detail, &e.CreatedAt)
		evs = append(evs, e)
		maxID = e.ID
	}
	rows.Close()
	if len(evs) == 0 {
		flash(w, "Nothing older than that date.")
		http.Redirect(w, r, "/admin/activity", http.StatusSeeOther)
		return
	}
	js, _ := json.MarshalIndent(evs, "", " ")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(js)
	gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	tx.Exec(`INSERT INTO audit_archives (before_date, rows, sha256, data, created_by) VALUES ($1,$2,$3,$4,$5)`, before, len(evs), hex.EncodeToString(sum[:]), buf.Bytes(), u.ID)
	tx.Exec(`DELETE FROM events WHERE created_at < $1 AND id <= $2`, before, maxID)
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.event(ctx, 0, u.ID, "activity archived", fmt.Sprintf("%d entries before %s", len(evs), before.Format("2006-01-02")))
	flash(w, fmt.Sprintf("Archived %d entries. Download the archive below.", len(evs)))
	http.Redirect(w, r, "/admin/activity", http.StatusSeeOther)
}

type Archive struct {
	ID         int64
	BeforeDate time.Time
	Rows       int
	SHA256     string
	Size       int64
	By         string
	CreatedAt  time.Time
}

func (a *App) archives(ctx context.Context) []Archive {
	rows, err := a.db().QueryContext(ctx, `SELECT x.id, x.before_date, x.rows, x.sha256, length(x.data), `+who("u")+`, x.created_at
		FROM audit_archives x LEFT JOIN users u ON u.id=x.created_by ORDER BY x.created_at DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Archive
	for rows.Next() {
		var x Archive
		rows.Scan(&x.ID, &x.BeforeDate, &x.Rows, &x.SHA256, &x.Size, &x.By, &x.CreatedAt)
		out = append(out, x)
	}
	return out
}

func (a *App) adminArchiveDownload(w http.ResponseWriter, r *http.Request, u *User) {
	var data []byte
	var before time.Time
	if err := a.db().QueryRowContext(r.Context(), `SELECT data, before_date FROM audit_archives WHERE id=$1`, formID(r.PathValue("id"))).Scan(&data, &before); err != nil {
		a.fail(w, errNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "activity-before-" + before.Format("2006-01-02") + ".json.gz"}))
	w.Write(data)
}

var _ = sql.ErrNoRows
