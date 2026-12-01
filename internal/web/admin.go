package web

import (
	"net/http"
	"net/mail"
	"strings"
	"time"
)

func (a *App) adminUsers(w http.ResponseWriter, r *http.Request, u *User) {
	people, err := a.people(r.Context(), false)
	if err != nil {
		a.fail(w, err)
		return
	}
	var stats struct {
		Cases, Files int64
		Bytes        int64
	}
	a.db().QueryRowContext(r.Context(), `SELECT (SELECT count(*) FROM cases), (SELECT count(*) FROM files), COALESCE((SELECT sum(size) FROM files),0)
		+ COALESCE((SELECT sum(size) FROM exports),0)`).Scan(&stats.Cases, &stats.Files, &stats.Bytes)
	a.render(w, r, u, "admin_users", "People", map[string]any{"Section": "admin", "Admin": "users", "People": people, "Stats": stats,
		"SSO": a.oidc.Config().Configured(), "Cache": a.cache.Healthy(r.Context()), "CacheConfigured": a.cache.Remote(), "TZ": a.tz.String()})
}

func (a *App) adminUserAdd(w http.ResponseWriter, r *http.Request, u *User) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > 254 {
		flashErr(w, "Enter the person's exact work email address.")
		http.Redirect(w, r, "/admin/people", http.StatusSeeOther)
		return
	}
	role := r.FormValue("role")
	if role != "admin" {
		role = "investigator"
	}
	_, err := a.db().ExecContext(r.Context(), `INSERT INTO users (email, name, role, added_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (email) DO UPDATE SET active=true, role=excluded.role`, email, clip(r.FormValue("name"), 120), role, u.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.event(r.Context(), 0, u.ID, "person added", email+" as "+role)
	a.configChange(r.Context(), u, "People", email, nil, map[string]any{"email": email, "role": role, "active": true})
	flash(w, email+" can now sign in with company SSO.")
	http.Redirect(w, r, "/admin/people", http.StatusSeeOther)
}

func (a *App) adminUserUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	id := formID(r.PathValue("id"))
	var email string
	if err := a.db().QueryRowContext(r.Context(), `SELECT email FROM users WHERE id=$1`, id).Scan(&email); err != nil {
		a.fail(w, errNotFound)
		return
	}
	if a.owners[email] {
		flashErr(w, email+" is listed in OWNER_EMAILS, so it is always an active administrator. Change that setting in Vibe instead.")
		http.Redirect(w, r, "/admin/people", http.StatusSeeOther)
		return
	}
	before := a.snapshotRow(r.Context(), `SELECT role, active, name FROM users WHERE id=$1`, id)
	defer func() {
		a.configChange(r.Context(), u, "People", email, before, a.snapshotRow(r.Context(), `SELECT role, active, name FROM users WHERE id=$1`, id))
	}()
	switch r.FormValue("action") {
	case "make_admin":
		a.db().ExecContext(r.Context(), `UPDATE users SET role='admin' WHERE id=$1`, id)
		a.event(r.Context(), 0, u.ID, "role changed", email+" → admin")
	case "make_investigator":
		if id == u.ID {
			flashErr(w, "You can't remove your own administrator role.")
			break
		}
		a.db().ExecContext(r.Context(), `UPDATE users SET role='investigator' WHERE id=$1`, id)
		a.event(r.Context(), 0, u.ID, "role changed", email+" → investigator")
	case "deactivate":
		if id == u.ID {
			flashErr(w, "You can't deactivate yourself.")
			break
		}
		a.db().ExecContext(r.Context(), `UPDATE users SET active=false WHERE id=$1`, id)
		a.db().ExecContext(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, id)
		a.event(r.Context(), 0, u.ID, "person deactivated", email)
		flash(w, email+" can no longer sign in. Their work stays in the cases.")
	case "activate":
		a.db().ExecContext(r.Context(), `UPDATE users SET active=true WHERE id=$1`, id)
		a.event(r.Context(), 0, u.ID, "person reactivated", email)
	case "rename":
		a.db().ExecContext(r.Context(), `UPDATE users SET name=$1 WHERE id=$2`, clip(r.FormValue("name"), 120), id)
	}
	http.Redirect(w, r, "/admin/people", http.StatusSeeOther)
}

func (a *App) adminActivity(w http.ResponseWriter, r *http.Request, u *User) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var events []Event
	if q != "" {
		like := "%" + strings.ReplaceAll(q, "%", `\%`) + "%"
		events = a.events(r.Context(), `WHERE e.action ILIKE $1 OR e.detail ILIKE $1 OR c.ref ILIKE $1 OR u.email ILIKE $1 OR u.name ILIKE $1
			ORDER BY e.created_at DESC LIMIT 500`, like)
	} else {
		events = a.events(r.Context(), `ORDER BY e.created_at DESC LIMIT 500`)
	}
	a.render(w, r, u, "admin_activity", "Activity", map[string]any{"Section": "admin", "Admin": "activity", "Events": events, "Q": q,
		"Archives": a.archives(r.Context()), "ArchiveMax": time.Now().AddDate(0, 0, -90).Format("2006-01-02")})
}
