package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Desktop alerts. While Watchpost is open in a tab, the page asks every
// minute for new emails in Mail review (and cases newly assigned to you) and
// the browser shows them as desktop notifications: on Linux, through the
// desktop's own notification service. Each person chooses what alerts them.
// Nothing leaves Watchpost and the browser.

type AlertPrefs struct {
	On       bool `json:"on"`
	ICANN    bool `json:"icann"`
	Legal    bool `json:"legal"`
	Trusted  bool `json:"trusted"`
	All      bool `json:"all"`
	Assigned bool `json:"assigned"`
}

func (a *App) alertPrefs(ctx context.Context, userID int64) AlertPrefs {
	p := AlertPrefs{ICANN: true, Legal: true, Trusted: true, Assigned: true}
	var raw []byte
	if a.db().QueryRowContext(ctx, `SELECT alert_prefs FROM users WHERE id=$1`, userID).Scan(&raw) == nil && len(raw) > 2 {
		json.Unmarshal(raw, &p)
	}
	return p
}

func (a *App) alertPrefsSave(w http.ResponseWriter, r *http.Request, u *User) {
	p := AlertPrefs{On: r.FormValue("on") == "on", ICANN: r.FormValue("icann") == "on", Legal: r.FormValue("legal") == "on",
		Trusted: r.FormValue("trusted") == "on", All: r.FormValue("all") == "on", Assigned: r.FormValue("assigned") == "on"}
	b, _ := json.Marshal(p)
	a.db().ExecContext(r.Context(), `UPDATE users SET alert_prefs=$2 WHERE id=$1`, u.ID, b)
	if p.On {
		flash(w, "Desktop alerts saved. Your browser may ask to allow notifications.")
	} else {
		flash(w, "Desktop alerts are off.")
	}
	http.Redirect(w, r, "/account#alerts", http.StatusSeeOther)
}

// alertStart is where a page's alert checks start, so only newer items pop up.
func (a *App) alertStart(ctx context.Context) int64 {
	var id int64
	a.db().QueryRowContext(ctx, `SELECT COALESCE(max(id),0) FROM mail_review`).Scan(&id)
	return id
}

type alertItem struct {
	Tag   string `json:"tag"`
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url"`
}

// alertsPoll answers the page's check: what's new since the last one.
func (a *App) alertsPoll(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	sinceT, _ := strconv.ParseInt(r.URL.Query().Get("t"), 10, 64)
	p := a.alertPrefs(ctx, u.ID)
	out := struct {
		Since   int64       `json:"since"`
		T       int64       `json:"t"`
		Waiting int         `json:"waiting"`
		Items   []alertItem `json:"items"`
	}{Since: since, T: time.Now().Unix()}
	out.Waiting = a.reviewWaiting(ctx)
	if p.On {
		ts := a.triageSettings(ctx)
		for _, it := range a.reviewItems(ctx, `WHERE r.id > $1 AND r.status='waiting' AND NOT r.junk ORDER BY r.id LIMIT 20`, since) {
			if it.ID > out.Since {
				out.Since = it.ID
			}
			trusted := isTrusted(ts.TrustedReporters, it.SenderAddr)
			title := ""
			switch {
			case it.ReqType == "icann_notice" && (p.ICANN || p.All):
				title = "ICANN " + it.ICANNLabel()
				if it.Due != nil {
					title += " · reply by " + it.Due.Format("Jan 2")
				}
			case (it.ReqType == "law_enforcement" || it.ReqType == "legal_request" || it.ReqType == "data_request") && (p.Legal || p.All):
				title = requestTypeNames[it.ReqType]
				title = strings.TrimSuffix(title, "s")
			case trusted && (p.Trusted || p.All):
				title = "Trusted reporter"
			case p.All:
				title = "New report"
			}
			if title == "" {
				continue
			}
			body := it.Subject
			if it.Target != "" {
				body = it.Target + " · " + clip(it.Sender, 60)
			}
			out.Items = append(out.Items, alertItem{Tag: "wp-mr-" + strconv.FormatInt(it.ID, 10), Title: title, Body: clip(body, 160), URL: "/mail-review/" + strconv.FormatInt(it.ID, 10)})
		}
		if p.Assigned && sinceT > 0 {
			rows, err := a.db().QueryContext(ctx, `SELECT c.ref, c.title, `+who("u")+` FROM events e JOIN cases c ON c.id=e.case_id LEFT JOIN users u ON u.id=e.actor_id
				WHERE e.action='assigned' AND c.assignee_id=$1 AND e.actor_id IS DISTINCT FROM $1 AND e.created_at > to_timestamp($2) ORDER BY e.id LIMIT 10`, u.ID, sinceT)
			if err == nil {
				for rows.Next() {
					var ref, t, by string
					rows.Scan(&ref, &t, &by)
					out.Items = append(out.Items, alertItem{Tag: "wp-as-" + ref, Title: "Assigned to you · " + ref, Body: clip(t, 120) + " (by " + by + ")", URL: "/cases/" + ref})
				}
				rows.Close()
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}
