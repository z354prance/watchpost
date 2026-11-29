package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

type Preset struct {
	ID          int64
	Name        string
	Kind        string
	Priority    string
	TitlePrefix string
	Tags        string
	Summary     string
	ChecklistID int64
	Active      bool
	UpdatedAt   time.Time
}

func (a *App) presets(ctx context.Context, activeOnly bool) []Preset {
	q := `SELECT id, name, kind, priority, title_prefix, tags, summary, COALESCE(checklist_template_id,0), active, updated_at FROM intake_presets`
	if activeOnly {
		q += ` WHERE active`
	}
	rows, err := a.db().QueryContext(ctx, q+` ORDER BY active DESC, name`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Preset
	for rows.Next() {
		var p Preset
		rows.Scan(&p.ID, &p.Name, &p.Kind, &p.Priority, &p.TitlePrefix, &p.Tags, &p.Summary, &p.ChecklistID, &p.Active, &p.UpdatedAt)
		out = append(out, p)
	}
	return out
}

func (a *App) adminPresets(w http.ResponseWriter, r *http.Request, u *User) {
	ps := a.presets(r.Context(), false)
	data := map[string]any{"Section": "admin", "Admin": "presets", "Presets": ps, "Kinds": kinds, "Priorities": priorities,
		"Checklists": a.checklistTemplates(r.Context(), true)}
	if e := r.URL.Query().Get("edit"); e == "new" {
		data["Edit"] = Preset{Active: true, Kind: "domain", Priority: "normal"}
	} else if id := formID(e); id > 0 {
		for _, p := range ps {
			if p.ID == id {
				data["Edit"] = p
			}
		}
	}
	a.render(w, r, u, "admin_presets", "Intake presets", data)
}

func (a *App) adminPresetSave(w http.ResponseWriter, r *http.Request, u *User) {
	p := Preset{ID: formID(r.FormValue("id")), Name: clip(r.FormValue("name"), 120), Kind: r.FormValue("kind"), Priority: r.FormValue("priority"),
		TitlePrefix: clip(r.FormValue("title_prefix"), 80), Tags: clip(r.FormValue("tags"), 200), Summary: clip(r.FormValue("summary"), 5000),
		ChecklistID: formID(r.FormValue("checklist")), Active: r.FormValue("active") == "on"}
	if p.Name == "" || !oneOf(p.Kind, kinds) || !oneOf(p.Priority, priorities) {
		flashErr(w, "A preset needs a name, a case type and a priority.")
		http.Redirect(w, r, "/admin/presets", http.StatusSeeOther)
		return
	}
	var cl any
	if p.ChecklistID > 0 {
		cl = p.ChecklistID
	}
	before := a.snapshotRow(r.Context(), `SELECT name, kind, priority, title_prefix, tags, summary, checklist_template_id, active FROM intake_presets WHERE id=$1`, p.ID)
	if p.ID > 0 {
		a.db().ExecContext(r.Context(), `UPDATE intake_presets SET name=$1, kind=$2, priority=$3, title_prefix=$4, tags=$5, summary=$6, checklist_template_id=$7, active=$8, updated_by=$9, updated_at=now() WHERE id=$10`,
			p.Name, p.Kind, p.Priority, p.TitlePrefix, p.Tags, p.Summary, cl, p.Active, u.ID, p.ID)
	} else {
		a.db().ExecContext(r.Context(), `INSERT INTO intake_presets (name, kind, priority, title_prefix, tags, summary, checklist_template_id, active, updated_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			p.Name, p.Kind, p.Priority, p.TitlePrefix, p.Tags, p.Summary, cl, p.Active, u.ID)
	}
	a.configChange(r.Context(), u, "Intake presets", p.Name, before, map[string]any{"name": p.Name, "kind": p.Kind, "priority": p.Priority,
		"title_prefix": p.TitlePrefix, "tags": p.Tags, "summary": p.Summary, "checklist_template_id": cl, "active": p.Active})
	flash(w, "Preset saved.")
	http.Redirect(w, r, "/admin/presets", http.StatusSeeOther)
}

type NoteTemplate struct {
	ID        int64
	Name      string
	Body      string
	Active    bool
	UpdatedAt time.Time
}

func (a *App) noteTemplates(ctx context.Context, activeOnly bool) []NoteTemplate {
	q := `SELECT id, name, body, active, updated_at FROM note_templates`
	if activeOnly {
		q += ` WHERE active`
	}
	rows, err := a.db().QueryContext(ctx, q+` ORDER BY active DESC, name`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []NoteTemplate
	for rows.Next() {
		var t NoteTemplate
		rows.Scan(&t.ID, &t.Name, &t.Body, &t.Active, &t.UpdatedAt)
		out = append(out, t)
	}
	return out
}

func (a *App) adminNoteTemplates(w http.ResponseWriter, r *http.Request, u *User) {
	ts := a.noteTemplates(r.Context(), false)
	data := map[string]any{"Section": "admin", "Admin": "notes", "Templates": ts}
	if e := r.URL.Query().Get("edit"); e == "new" {
		data["Edit"] = NoteTemplate{Active: true}
	} else if id := formID(e); id > 0 {
		for _, t := range ts {
			if t.ID == id {
				data["Edit"] = t
			}
		}
	}
	a.render(w, r, u, "admin_notes", "Note templates", data)
}

func (a *App) adminNoteTemplateSave(w http.ResponseWriter, r *http.Request, u *User) {
	id := formID(r.FormValue("id"))
	name, body, active := clip(r.FormValue("name"), 120), clip(r.FormValue("body"), 10000), r.FormValue("active") == "on"
	if name == "" || strings.TrimSpace(body) == "" {
		flashErr(w, "A note template needs a name and text.")
		http.Redirect(w, r, "/admin/notes", http.StatusSeeOther)
		return
	}
	before := a.snapshotRow(r.Context(), `SELECT name, body, active FROM note_templates WHERE id=$1`, id)
	if id > 0 {
		a.db().ExecContext(r.Context(), `UPDATE note_templates SET name=$1, body=$2, active=$3, updated_by=$4, updated_at=now() WHERE id=$5`, name, body, active, u.ID, id)
	} else {
		a.db().ExecContext(r.Context(), `INSERT INTO note_templates (name, body, active, updated_by) VALUES ($1,$2,$3,$4)`, name, body, active, u.ID)
	}
	a.configChange(r.Context(), u, "Note templates", name, before, map[string]any{"name": name, "body": body, "active": active})
	flash(w, "Note template saved.")
	http.Redirect(w, r, "/admin/notes", http.StatusSeeOther)
}

// Recovery drafts: private, per person, kept for 7 days. The browser saves
// typing a few seconds after it pauses; restoring is always a choice.
const draftTTL = 7 * 24 * time.Hour

func validDraftKey(k string) bool {
	if len(k) == 0 || len(k) > 120 {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_:/.", r)) {
			return false
		}
	}
	return true
}

func (a *App) draftGet(w http.ResponseWriter, r *http.Request, u *User) {
	key := r.URL.Query().Get("key")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !validDraftKey(key) {
		w.Write([]byte(`{}`))
		return
	}
	var body string
	var at time.Time
	err := a.db().QueryRowContext(r.Context(), `SELECT body, updated_at FROM drafts WHERE user_id=$1 AND key=$2 AND updated_at > now() - interval '7 days'`, u.ID, key).Scan(&body, &at)
	if err != nil {
		w.Write([]byte(`{}`))
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"body": body, "saved": at.In(a.tz).Format("Jan 2, 3:04 PM")})
}

func (a *App) draftSave(w http.ResponseWriter, r *http.Request, u *User) {
	key := r.FormValue("key")
	body := r.FormValue("body")
	if !validDraftKey(key) || len(body) > 60000 {
		http.Error(w, "bad draft", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if strings.TrimSpace(body) == "" {
		a.db().ExecContext(ctx, `DELETE FROM drafts WHERE user_id=$1 AND key=$2`, u.ID, key)
	} else {
		a.db().ExecContext(ctx, `INSERT INTO drafts (user_id, key, body) VALUES ($1,$2,$3)
			ON CONFLICT (user_id, key) DO UPDATE SET body=excluded.body, updated_at=now()`, u.ID, key, body)
	}
	a.db().ExecContext(ctx, `DELETE FROM drafts WHERE updated_at < now() - interval '7 days'`)
	w.WriteHeader(http.StatusNoContent)
}
