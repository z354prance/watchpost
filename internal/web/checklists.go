package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/lib/pq"
	"net/http"
	"strings"
	"time"
)

type ChecklistStep struct {
	Text     string `json:"text"`
	Response bool   `json:"response,omitempty"`
}

type ChecklistTemplate struct {
	ID        int64
	Name      string
	Steps     []ChecklistStep
	Active    bool
	UpdatedAt time.Time
	By        string
	Types     []string // request types it's attached to automatically
}

// ForType says whether the template goes on cases of this request type.
func (t ChecklistTemplate) ForType(k string) bool {
	for _, x := range t.Types {
		if x == k {
			return true
		}
	}
	return false
}

// StepsText is the editable one-step-per-line form; "?" marks a step that
// needs a written response.
func (t ChecklistTemplate) StepsText() string {
	var lines []string
	for _, s := range t.Steps {
		if s.Response {
			lines = append(lines, "? "+s.Text)
		} else {
			lines = append(lines, s.Text)
		}
	}
	return strings.Join(lines, "\n")
}

func parseSteps(text string) []ChecklistStep {
	var out []ChecklistStep
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		s := ChecklistStep{Text: line}
		if strings.HasPrefix(line, "?") {
			s.Text, s.Response = strings.TrimSpace(strings.TrimPrefix(line, "?")), true
		}
		if s.Text != "" && len(out) < 50 {
			s.Text = clip(s.Text, 300)
			out = append(out, s)
		}
	}
	return out
}

type CaseChecklist struct {
	ID        int64
	Name      string
	Hidden    bool
	Items     []ChecklistItem
	Done      int
	CreatedBy string
	CreatedAt time.Time
}

type ChecklistItem struct {
	ID            int64
	Text          string
	NeedsResponse bool
	Response      string
	DoneAt        *time.Time
	DoneBy        string
}

func (a *App) checklistTemplates(ctx context.Context, activeOnly bool) []ChecklistTemplate {
	q := `SELECT t.id, t.name, t.steps, t.active, t.updated_at, COALESCE(` + who("u") + `,'Starter template'), t.request_types FROM checklist_templates t LEFT JOIN users u ON u.id=t.updated_by`
	if activeOnly {
		q += ` WHERE t.active`
	}
	rows, err := a.db().QueryContext(ctx, q+` ORDER BY t.active DESC, t.name`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []ChecklistTemplate
	for rows.Next() {
		var t ChecklistTemplate
		var steps []byte
		var types pq.StringArray
		rows.Scan(&t.ID, &t.Name, &steps, &t.Active, &t.UpdatedAt, &t.By, &types)
		t.Types = types
		json.Unmarshal(steps, &t.Steps)
		out = append(out, t)
	}
	return out
}

func (a *App) caseChecklists(ctx context.Context, caseID int64) []CaseChecklist {
	rows, err := a.db().QueryContext(ctx, `SELECT l.id, l.name, l.hidden, `+who("u")+`, l.created_at FROM case_checklists l
		LEFT JOIN users u ON u.id=l.created_by WHERE l.case_id=$1 ORDER BY l.created_at`, caseID)
	if err != nil {
		return nil
	}
	var out []CaseChecklist
	for rows.Next() {
		var c CaseChecklist
		rows.Scan(&c.ID, &c.Name, &c.Hidden, &c.CreatedBy, &c.CreatedAt)
		out = append(out, c)
	}
	rows.Close()
	for i := range out {
		items, err := a.db().QueryContext(ctx, `SELECT i.id, i.text, i.needs_response, i.response, i.done_at, COALESCE(`+who("u")+`,'')
			FROM checklist_items i LEFT JOIN users u ON u.id=i.done_by WHERE i.checklist_id=$1 ORDER BY i.pos`, out[i].ID)
		if err != nil {
			continue
		}
		for items.Next() {
			var it ChecklistItem
			var done sql.NullTime
			items.Scan(&it.ID, &it.Text, &it.NeedsResponse, &it.Response, &done, &it.DoneBy)
			it.DoneAt = nullTime(done)
			if it.DoneAt != nil {
				out[i].Done++
			}
			out[i].Items = append(out[i].Items, it)
		}
		items.Close()
	}
	return out
}

func (a *App) addChecklist(ctx context.Context, caseID, userID int64, name string, steps []ChecklistStep) error {
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRow(`INSERT INTO case_checklists (case_id, name, created_by) VALUES ($1,$2,$3) RETURNING id`, caseID, name, nullID(userID)).Scan(&id); err != nil {
		return err
	}
	for i, s := range steps {
		if _, err := tx.Exec(`INSERT INTO checklist_items (checklist_id, pos, text, needs_response) VALUES ($1,$2,$3,$4)`, id, i, s.Text, s.Response); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (a *App) checklistCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	name := clip(r.FormValue("name"), 120)
	var steps []ChecklistStep
	if id := formID(r.FormValue("template")); id > 0 {
		for _, t := range a.checklistTemplates(r.Context(), true) {
			if t.ID == id {
				steps = t.Steps
				if name == "" {
					name = t.Name
				}
			}
		}
	} else {
		steps = parseSteps(r.FormValue("steps"))
	}
	if name == "" {
		name = "Checklist"
	}
	if len(steps) == 0 {
		flashErr(w, "A checklist needs at least one step.")
	} else if err := a.addChecklist(r.Context(), c.ID, u.ID, name, steps); err != nil {
		a.fail(w, err)
		return
	} else {
		a.event(r.Context(), c.ID, u.ID, "checklist added", fmt.Sprintf("%s (%d steps)", name, len(steps)))
	}
	http.Redirect(w, r, caseURL(c, "")+"#checklists", http.StatusSeeOther)
}

func (a *App) checklistItem(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	id := formID(r.PathValue("id"))
	var text string
	var needs bool
	err := a.db().QueryRowContext(ctx, `SELECT i.text, i.needs_response FROM checklist_items i JOIN case_checklists l ON l.id=i.checklist_id
		WHERE i.id=$1 AND l.case_id=$2`, id, c.ID).Scan(&text, &needs)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	switch r.FormValue("action") {
	case "done":
		resp := clip(r.FormValue("response"), 5000)
		if needs && resp == "" {
			flashErr(w, "This step needs a written response before it can be ticked off.")
			break
		}
		a.db().ExecContext(ctx, `UPDATE checklist_items SET done_at=now(), done_by=$1, response=$2 WHERE id=$3`, u.ID, resp, id)
		a.event(ctx, c.ID, u.ID, "checklist step done", clip(text, 120))
	case "undo":
		a.db().ExecContext(ctx, `UPDATE checklist_items SET done_at=NULL, done_by=NULL WHERE id=$1`, id)
		a.event(ctx, c.ID, u.ID, "checklist step reopened", clip(text, 120))
	}
	http.Redirect(w, r, caseURL(c, "")+"#checklists", http.StatusSeeOther)
}

func (a *App) checklistToggle(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	a.db().ExecContext(r.Context(), `UPDATE case_checklists SET hidden = NOT hidden WHERE id=$1 AND case_id=$2`, formID(r.PathValue("id")), c.ID)
	http.Redirect(w, r, caseURL(c, "")+"#checklists", http.StatusSeeOther)
}

func (a *App) adminChecklists(w http.ResponseWriter, r *http.Request, u *User) {
	ts := a.checklistTemplates(r.Context(), false)
	data := map[string]any{"Section": "admin", "Admin": "checklists", "Templates": ts, "ReqTypes": requestTypeOrder, "ReqNames": requestTypeNames}
	if e := r.URL.Query().Get("edit"); e == "new" {
		data["Edit"] = ChecklistTemplate{Active: true}
	} else if id := formID(e); id > 0 {
		for _, t := range ts {
			if t.ID == id {
				data["Edit"] = t
			}
		}
	}
	a.render(w, r, u, "admin_checklists", "Checklists", data)
}

func (a *App) adminChecklistSave(w http.ResponseWriter, r *http.Request, u *User) {
	name := clip(r.FormValue("name"), 120)
	steps := parseSteps(r.FormValue("steps"))
	if name == "" || len(steps) == 0 {
		flashErr(w, "A checklist template needs a name and at least one step.")
		http.Redirect(w, r, "/admin/checklists", http.StatusSeeOther)
		return
	}
	js, _ := json.Marshal(steps)
	active := r.FormValue("active") == "on"
	var types []string
	for _, k := range r.Form["types"] {
		if oneOf(k, requestTypeOrder) {
			types = append(types, k)
		}
	}
	id := formID(r.FormValue("id"))
	before := a.snapshotRow(r.Context(), `SELECT name, steps, active FROM checklist_templates WHERE id=$1`, id)
	if id > 0 {
		a.db().ExecContext(r.Context(), `UPDATE checklist_templates SET name=$1, steps=$2, active=$3, updated_by=$4, updated_at=now(), request_types=$6 WHERE id=$5`, name, js, active, u.ID, id, pq.Array(types))
	} else {
		a.db().QueryRowContext(r.Context(), `INSERT INTO checklist_templates (name, steps, active, updated_by, request_types) VALUES ($1,$2,$3,$4,$5) RETURNING id`, name, js, active, u.ID, pq.Array(types)).Scan(&id)
	}
	a.configChange(r.Context(), u, "Checklists", name, before, map[string]any{"name": name, "steps": steps, "active": active})
	flash(w, "Checklist template saved. Checklists already on cases are not changed.")
	http.Redirect(w, r, "/admin/checklists", http.StatusSeeOther)
}
