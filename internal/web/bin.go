package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// Cases in the recycle bin are kept this long, then removed for good.
const binDays = 30

type BinnedCase struct {
	ID        int64
	Ref       string
	Title     string
	Kind      string
	Target    string
	DeletedBy string
	DeletedAt time.Time
	Reason    string
	Bytes     int64
	PurgeOn   time.Time
}

// caseDelete moves a case to the recycle bin. Everything on it is kept until
// it is restored, removed for good, or the retention period ends.
func (a *App) caseDelete(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	reason := clip(strings.TrimSpace(r.FormValue("reason")), 500)
	if _, err := a.db().ExecContext(ctx, `UPDATE case_rows SET deleted_at=now(), deleted_by=$1, delete_reason=$2 WHERE id=$3 AND deleted_at IS NULL`, u.ID, reason, c.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.event(ctx, c.ID, u.ID, "moved case to recycle bin", reason)
	a.event(ctx, 0, u.ID, "moved case to recycle bin", c.Ref+" · "+c.Title)
	flash(w, c.Ref+" was moved to the recycle bin. An administrator can restore it for "+itoa(binDays)+" days.")
	http.Redirect(w, r, "/cases", http.StatusSeeOther)
}

func (a *App) binned(ctx context.Context) []BinnedCase {
	rows, err := a.db().QueryContext(ctx, `SELECT c.id, c.ref, c.title, c.kind, c.target, `+who("u")+`, c.deleted_at, c.delete_reason,
		COALESCE((SELECT sum(size) FROM files WHERE case_id=c.id),0) + COALESCE((SELECT sum(length(pdf)) FROM letters WHERE case_id=c.id),0)
		FROM case_rows c LEFT JOIN users u ON u.id=c.deleted_by WHERE c.deleted_at IS NOT NULL ORDER BY c.deleted_at DESC`)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []BinnedCase
	for rows.Next() {
		var b BinnedCase
		rows.Scan(&b.ID, &b.Ref, &b.Title, &b.Kind, &b.Target, &b.DeletedBy, &b.DeletedAt, &b.Reason, &b.Bytes)
		b.PurgeOn = b.DeletedAt.AddDate(0, 0, binDays)
		out = append(out, b)
	}
	return out
}

func (a *App) adminBin(w http.ResponseWriter, r *http.Request, u *User) {
	items := a.binned(r.Context())
	var total int64
	for _, b := range items {
		total += b.Bytes
	}
	a.render(w, r, u, "admin_bin", "Recycle bin", map[string]any{"Section": "admin", "Admin": "bin", "Items": items, "Total": total, "Days": binDays})
}

// adminBinAction restores a case, removes one for good, or empties the bin.
func (a *App) adminBinAction(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	action := r.FormValue("action")
	defer http.Redirect(w, r, "/admin/bin", http.StatusSeeOther)
	if action == "empty" {
		if r.FormValue("confirm") != "on" {
			flashErr(w, "Tick the box to confirm emptying the recycle bin.")
			return
		}
		res, err := a.db().ExecContext(ctx, `DELETE FROM case_rows WHERE deleted_at IS NOT NULL`)
		if err != nil {
			flashErr(w, "The recycle bin could not be emptied.")
			return
		}
		n, _ := res.RowsAffected()
		a.event(ctx, 0, u.ID, "emptied recycle bin", itoa(int(n))+" case(s) removed permanently")
		flash(w, "The recycle bin was emptied.")
		return
	}
	var id int64
	var ref string
	if err := a.db().QueryRowContext(ctx, `SELECT id, ref FROM case_rows WHERE id=$1 AND deleted_at IS NOT NULL`, formID(r.FormValue("id"))).Scan(&id, &ref); err != nil {
		flashErr(w, "That case is no longer in the recycle bin.")
		return
	}
	switch action {
	case "restore":
		a.db().ExecContext(ctx, `UPDATE case_rows SET deleted_at=NULL, deleted_by=NULL, delete_reason='', updated_at=now() WHERE id=$1`, id)
		a.event(ctx, id, u.ID, "restored case from recycle bin", "")
		flash(w, ref+" was restored.")
	case "purge":
		if strings.ToUpper(strings.TrimSpace(r.FormValue("confirm"))) != ref {
			flashErr(w, "Type the case reference exactly to delete it permanently.")
			return
		}
		a.db().ExecContext(ctx, `DELETE FROM case_rows WHERE id=$1 AND deleted_at IS NOT NULL`, id)
		a.event(ctx, 0, u.ID, "permanently deleted case", ref)
		flash(w, ref+" and all of its records were permanently deleted.")
	}
}

// purgeBin removes cases whose time in the recycle bin has run out. It runs
// from the scheduler loop; DELETE is idempotent across replicas.
func (a *App) purgeBin(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	rows, err := db.QueryContext(ctx, `DELETE FROM case_rows WHERE deleted_at < now() - make_interval(days => $1) RETURNING ref`, binDays)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var ref string
		rows.Scan(&ref)
		a.event(ctx, 0, 0, "recycle bin removed case after "+itoa(binDays)+" days", ref)
	}
}
