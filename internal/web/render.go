package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Page struct {
	Title    string
	Section  string
	User     *User
	Flash    string
	FlashErr bool
	Version  string
	Data     map[string]any
	Counts   NavCounts
	Path     string // current page, for the theme switch to return to
	Hydra    *HydraAlert
	Alerts   bool  // desktop alerts on for this person
	AlertID  int64 // check for Mail review items after this one
}

type NavCounts struct {
	Mentions    int
	Escalations int
	Overdue     int
	Reviews     int
	MailReview  int
}

func (a *App) render(w http.ResponseWriter, r *http.Request, u *User, name, title string, data map[string]any) {
	a.renderCode(w, r, u, http.StatusOK, name, title, data)
}

func (a *App) renderCode(w http.ResponseWriter, r *http.Request, u *User, code int, name, title string, data map[string]any) {
	t, ok := a.pages[name]
	if !ok {
		http.Error(w, "missing template "+name, 500)
		return
	}
	p := Page{Title: title, User: u, Version: a.version, Data: data}
	if s, ok := data["Section"].(string); ok {
		p.Section = s
	}
	if r != nil {
		if c, err := r.Cookie("wp_flash"); err == nil {
			if v, err := url.QueryUnescape(c.Value); err == nil {
				p.Flash = strings.TrimPrefix(v, "!")
				p.FlashErr = strings.HasPrefix(v, "!")
			}
			http.SetCookie(w, &http.Cookie{Name: "wp_flash", Value: "", Path: "/", MaxAge: -1})
		}
	}
	if u != nil && r != nil {
		p.Counts = a.navCounts(r.Context(), u)
		p.Hydra = a.hydraAlertFor(u, p.Section)
		if a.alertPrefs(r.Context(), u.ID).On {
			p.Alerts, p.AlertID = true, a.alertStart(r.Context())
		}
		if r.Method == http.MethodGet {
			p.Path = r.URL.RequestURI()
		}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", p); err != nil {
		a.log.Printf("render %s: %v", name, err)
		http.Error(w, "Could not render this page.", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(buf.Bytes())
}

func (a *App) navCounts(ctx context.Context, u *User) NavCounts {
	var n NavCounts
	db := a.db()
	if db == nil {
		return n
	}
	db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM mentions WHERE user_id=$1 AND read_at IS NULL),
		(SELECT count(*) FROM escalations WHERE status='open' AND (to_user_id=$1 OR (to_user_id IS NULL AND $2))),
		(SELECT count(*) FROM followups f JOIN cases c ON c.id=f.case_id WHERE f.done_at IS NULL AND c.status<>'closed'
			AND f.due_on <= $3 AND COALESCE(f.assignee_id, c.assignee_id)=$1),
		(SELECT count(*) FROM decision_reviews WHERE status='requested' AND reviewer_id=$1)`,
		u.ID, u.IsAdmin(), a.today()).Scan(&n.Mentions, &n.Escalations, &n.Overdue, &n.Reviews)
	n.MailReview = a.reviewWaiting(ctx)
	return n
}

// renderStatus shows a simple message page (no navigation).
func (a *App) renderStatus(w http.ResponseWriter, code int, title, msg string, refresh bool) {
	a.renderCode(w, nil, nil, code, "status", title, map[string]any{"Message": msg, "Refresh": refresh})
}

// renderHTML is renderStatus with trusted HTML in the message.
func (a *App) renderHTML(w http.ResponseWriter, code int, title string, htmlMsg string) {
	a.renderCode(w, nil, nil, code, "status", title, map[string]any{"HTML": template.HTML(htmlMsg)})
}

func flash(w http.ResponseWriter, msg string) {
	http.SetCookie(w, &http.Cookie{Name: "wp_flash", Value: url.QueryEscape(msg), Path: "/", MaxAge: 60, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func flashErr(w http.ResponseWriter, msg string) { flash(w, "!"+msg) }

func back(w http.ResponseWriter, r *http.Request, fallback string) {
	target := fallback
	if ref := r.FormValue("return"); ref != "" {
		target = safeNext(ref)
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (a *App) today() string { return time.Now().In(a.tz).Format("2006-01-02") }

func (a *App) event(ctx context.Context, caseID int64, actor int64, action, detail string) {
	var cid any
	if caseID != 0 {
		cid = caseID
	}
	var who any
	if actor != 0 {
		who = actor
	}
	if _, err := a.db().ExecContext(ctx, `INSERT INTO events (case_id, actor_id, action, detail) VALUES ($1,$2,$3,$4)`, cid, who, action, detail); err != nil {
		a.log.Printf("event: %v", err)
	}
	a.scheduleIndex(caseID)
}

func formID(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func (a *App) funcs() template.FuncMap {
	return template.FuncMap{
		"time": func(t any) string {
			tt, ok := asTime(t)
			if !ok {
				return ""
			}
			return tt.In(a.tz).Format("Jan 2, 2006 3:04 PM")
		},
		"iso": func(t any) string {
			tt, ok := asTime(t)
			if !ok {
				return ""
			}
			return tt.UTC().Format(time.RFC3339)
		},
		"date": func(t any) string {
			tt, ok := asTime(t)
			if !ok {
				return ""
			}
			return tt.Format("Jan 2, 2006")
		},
		"ago": func(t any) string {
			tt, ok := asTime(t)
			if !ok {
				return ""
			}
			return ago(time.Since(tt))
		},
		"tz": func() string { return a.tz.String() },
		"json": func(v any) string {
			b, _ := json.MarshalIndent(v, "", "  ")
			return string(b)
		},
		"deref": func(b *bool) bool { return b != nil && *b },
		"hasTag": func(tags []string, t string) bool {
			for _, x := range tags {
				if x == t {
					return true
				}
			}
			return false
		},
		"bytes": func(v any) string {
			switch n := v.(type) {
			case int:
				return formatBytes(int64(n))
			case int64:
				return formatBytes(n)
			}
			return fmt.Sprint(v)
		},
		"initials": func(s string) string {
			f := strings.Fields(strings.Split(s, "@")[0])
			if len(f) == 0 {
				return "?"
			}
			out := string([]rune(f[0])[:1])
			if len(f) > 1 {
				out += string([]rune(f[len(f)-1])[:1])
			}
			return strings.ToUpper(out)
		},
		"title": func(s string) string {
			if s == "" {
				return s
			}
			return strings.ToUpper(s[:1]) + strings.ReplaceAll(s[1:], "_", " ")
		},
		"eq":  func(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) },
		"add": func(a, b int) int { return a + b },
		"short": func(s string, n int) string {
			r := []rune(s)
			if len(r) <= n {
				return s
			}
			return string(r[:n]) + "…"
		},
		"list":        func(v ...string) []string { return v },
		"pair":        func(a, b any) []any { return []any{a, b} },
		"adminPage":   adminPageFor,
		"adminGroups": func() []adminGroup { return adminGroups },
		"hasPrefix":   strings.HasPrefix,
		"roleName":    func(r any) string { return reportRoleNames[fmt.Sprint(r)] },
		"hours": func(h *float64) string {
			if h == nil {
				return ""
			}
			switch v := *h; {
			case v < 1:
				return fmt.Sprintf("%d min", int(v*60+0.5))
			case v < 48:
				return fmt.Sprintf("%.1f h", v)
			default:
				return fmt.Sprintf("%.1f days", v/24)
			}
		},
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[fmt.Sprint(kv[i])] = kv[i+1]
			}
			return m
		},
		"lines":    func(s string) []string { return strings.Split(s, "\n") },
		"overdue":  func(d string) bool { return d != "" && d < a.today() },
		"dueToday": func(d string) bool { return d == a.today() },
		"todayStr": a.today,
		"ext": func(name string) string {
			if i := strings.LastIndex(name, "."); i >= 0 && len(name)-i <= 6 && len(name)-i > 1 {
				return strings.ToUpper(name[i+1:])
			}
			return "FILE"
		},
	}
}

func asTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, !t.IsZero()
	case *time.Time:
		if t == nil {
			return time.Time{}, false
		}
		return *t, !t.IsZero()
	}
	return time.Time{}, false
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
	return fmt.Sprintf("%dmo ago", int(d.Hours()/24/30))
}

func formatBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	case n < 1<<30:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
}
