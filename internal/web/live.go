package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"time"
)

type liveUpdate struct {
	Who    string `json:"who"`
	Action string `json:"action"`
	At     string `json:"at"`
}

// caseLive returns what changed on a case since the page was loaded: new
// notes as ready-to-insert HTML, and other people's activity as a summary.
func (a *App) caseLive(w http.ResponseWriter, r *http.Request, u *User) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	sinceEvent, sinceNote := formID(r.URL.Query().Get("event")), formID(r.URL.Query().Get("note"))
	out := map[string]any{"event": sinceEvent, "note": sinceNote}

	var notesHTML bytes.Buffer
	if t, ok := a.pages["case"]; ok {
		base := "/cases/" + c.Ref
		for _, n := range a.notes(ctx, c.ID, u.ID) {
			if n.ID <= sinceNote {
				continue
			}
			if err := t.ExecuteTemplate(&notesHTML, "noteitem", map[string]any{"N": n, "Base": base, "U": u}); err != nil {
				a.log.Print(err)
				break
			}
			out["note"] = n.ID
		}
	}
	out["notes"] = notesHTML.String()

	updates := []liveUpdate{}
	rows, err := a.db().QueryContext(ctx, `SELECT e.id, COALESCE(e.actor_id,0), COALESCE(`+who("u")+`,'Watchpost'), e.action, e.created_at
		FROM events e LEFT JOIN users u ON u.id=e.actor_id WHERE e.case_id=$1 AND e.id > $2 ORDER BY e.id LIMIT 50`, c.ID, sinceEvent)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, actor int64
			var name, action string
			var at time.Time
			rows.Scan(&id, &actor, &name, &action, &at)
			out["event"] = id
			// Notes arrive above; your own actions already reloaded the page.
			if actor == u.ID || action == "note" {
				continue
			}
			updates = append(updates, liveUpdate{Who: name, Action: action, At: at.In(a.tz).Format("3:04 PM")})
		}
	}
	out["updates"] = updates
	json.NewEncoder(w).Encode(out)
}
