package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

func (a *App) lookups(ctx context.Context, caseID int64) []Lookup {
	rows, err := a.db().QueryContext(ctx, `SELECT l.id, l.kind, l.target, l.status, l.result, l.error, `+who("u")+`, l.started_at, l.completed_at, (l.schedule_id IS NOT NULL OR l.takedown), l.pinned
		FROM lookups l LEFT JOIN users u ON u.id=l.requested_by WHERE l.case_id=$1 ORDER BY l.started_at DESC LIMIT 200`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Lookup
	for rows.Next() {
		var l Lookup
		var raw []byte
		var done any
		rows.Scan(&l.ID, &l.Kind, &l.Target, &l.Status, &raw, &l.Error, &l.By, &l.StartedAt, &done, &l.Scheduled, &l.Pinned)
		if t, ok := done.(time.Time); ok {
			l.CompletedAt = &t
		}
		l.Result = jsonMap(raw)
		if l.Kind == "rdap" && l.Result != nil {
			if rawDoc, ok := l.Result["raw"]; ok {
				b, _ := json.MarshalIndent(rawDoc, "", "  ")
				l.Raw = b
				delete(l.Result, "raw")
			}
		}
		out = append(out, l)
	}
	return out
}

var lookupKinds = map[string]string{"dns": "DNS records", "rdap": "RDAP registration", "network": "IP network context", "reputation": "IP reputation", "contacts": "Where to report"}

func (a *App) lookupRun(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	dest := caseURL(c, "investigation")
	var target investigate.Target
	var err error
	if raw := strings.TrimSpace(r.FormValue("target")); raw != "" {
		// An indicator found in the case (for example an IP from an email).
		target, err = investigate.TargetFor("domain", raw)
	} else {
		target, err = investigate.TargetFor(c.Kind, c.Target)
	}
	if err != nil {
		flashErr(w, err.Error())
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	var kinds []string
	for _, k := range r.Form["kind"] {
		if _, ok := lookupKinds[k]; ok {
			if (k == "network" || k == "reputation") && target.Kind != "ip" {
				continue
			}
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		flashErr(w, "Choose a lookup that applies to "+target.Value+".")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if target.Kind == "ip" {
		addr, _ := netip.ParseAddr(target.Value)
		if !investigate.IsPublic(addr) {
			flashErr(w, target.Value+" is a private or reserved address; nothing to look up.")
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
	}
	if !a.cache.Allow(r.Context(), fmt.Sprintf("lookup:user:%d", u.ID), 20, time.Minute) ||
		!a.cache.Allow(r.Context(), fmt.Sprintf("lookup:case:%d", c.ID), 40, time.Hour) {
		flashErr(w, "Too many lookups in a short time. Wait a minute and try again.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	a.startLookupsFor(c.ID, target.Value, u.ID, kinds, 0)
	a.event(r.Context(), c.ID, u.ID, "lookup requested", strings.Join(kinds, ", ")+" for "+target.Value)
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// startLookups records each lookup as running and completes it in the background.
func (a *App) startLookups(caseID int64, kind, rawTarget string, userID int64, kinds []string) {
	target, err := investigate.TargetFor(kind, rawTarget)
	if err != nil {
		return
	}
	a.startLookupsFor(caseID, target.Value, userID, kinds, 0)
}

// startLookupsFor runs lookups for a normalised domain or IP. scheduleID is
// set when a collection schedule started the run.
func (a *App) startLookupsFor(caseID int64, rawTarget string, userID int64, kinds []string, scheduleID int64) {
	target, err := investigate.TargetFor("domain", rawTarget)
	if err != nil {
		return
	}
	var by, sched any
	if userID != 0 {
		by = userID
	}
	if scheduleID != 0 {
		sched = scheduleID
	}
	for _, k := range kinds {
		if (k == "network" || k == "reputation") && target.Kind != "ip" {
			continue
		}
		var id int64
		if err := a.db().QueryRow(`INSERT INTO lookups (case_id, kind, target, requested_by, schedule_id) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
			caseID, k, target.Value, by, sched).Scan(&id); err != nil {
			a.log.Printf("lookup insert: %v", err)
			continue
		}
		a.bg.Add(1)
		go func(id int64, k string) {
			defer a.bg.Done()
			ctx, cancel := context.WithTimeout(a.bgCtx, 45*time.Second)
			defer cancel()
			result, err := a.runLookup(ctx, k, target)
			status, msg := "done", ""
			if err != nil {
				status, msg = "failed", err.Error()
			}
			var raw []byte
			if err == nil && result != nil {
				raw, _ = json.Marshal(result)
			}
			if _, err := a.db().Exec(`UPDATE lookups SET status=$1, result=$2, error=$3, completed_at=now() WHERE id=$4`, status, raw, clip(msg, 1000), id); err != nil {
				a.log.Printf("lookup update: %v", err)
			}
			a.scheduleIndex(caseID)
		}(id, k)
	}
}

func (a *App) runLookup(ctx context.Context, kind string, t investigate.Target) (any, error) {
	cacheKey := "lookup:" + kind + ":" + t.Value
	if kind == "dns" || kind == "rdap" || kind == "network" || kind == "contacts" {
		if v, ok := a.cache.Get(ctx, cacheKey); ok {
			var m map[string]any
			if json.Unmarshal([]byte(v), &m) == nil {
				m["cached"] = "Answer reused from a lookup made in the last 10 minutes."
				return m, nil
			}
		}
	}
	var result any
	var err error
	switch kind {
	case "dns":
		result, err = a.tools.DNS(ctx, t)
	case "rdap":
		result, err = a.tools.RDAP(ctx, t)
	case "network":
		result, err = a.tools.Network(ctx, t.Value)
	case "reputation":
		result, err = a.tools.Reputation(ctx, t.Value)
	case "contacts":
		result, err = a.tools.WhereToReport(ctx, t)
	}
	if err == nil && kind != "reputation" {
		if b, e := json.Marshal(result); e == nil && len(b) < 1<<20 {
			a.cache.Set(ctx, cacheKey, string(b), 10*time.Minute)
		}
	}
	return result, err
}

func (a *App) urlTool(w http.ResponseWriter, r *http.Request, u *User) {
	data := map[string]any{"Section": "tools"}
	if r.Method == http.MethodPost {
		raw := r.FormValue("url")
		data["Input"] = raw
		res, err := investigate.InspectURL(raw)
		if err != nil {
			data["Error"] = err.Error()
		}
		data["Result"] = res
		if res.Host != "" {
			kind := "domain"
			if _, err := netip.ParseAddr(res.Host); err == nil {
				kind = "ip"
			}
			data["NewCase"] = "/cases/new?kind=" + kind + "&target=" + res.Host
		}
	}
	a.render(w, r, u, "url_tool", "URL inspector", data)
}

var reportRoleNames = map[string]string{"registrar": "Registrar", "reseller": "Reseller", "registrant": "Registrant",
	"hosting": "Hosting provider", "cdn": "CDN / proxy", "email": "Email provider", "dns": "DNS provider"}

// reportTool is the standalone "Where to report" page: who to send an abuse
// report to for any domain, URL, email address or IP. Defanged input is fine.
// Nothing is saved.
func (a *App) reportTool(w http.ResponseWriter, r *http.Request, u *User) {
	data := map[string]any{"Section": "report"}
	if r.Method == http.MethodPost {
		raw := strings.TrimSpace(r.FormValue("target"))
		data["Input"] = raw
		kind := "domain"
		if strings.Contains(investigate.Refang(raw), "@") && !strings.Contains(investigate.Refang(raw), "/") {
			kind = "email"
		}
		target, err := investigate.TargetFor(kind, raw)
		if err == nil && target.Kind == "ip" {
			if addr, e := netip.ParseAddr(target.Value); e == nil && !investigate.IsPublic(addr.Unmap()) {
				err = fmt.Errorf("%s is a private or reserved address; nothing to look up", target.Value)
			}
		}
		if err == nil && !a.cache.Allow(r.Context(), fmt.Sprintf("lookup:user:%d", u.ID), 20, time.Minute) {
			err = fmt.Errorf("Too many lookups in a short time. Wait a minute and try again.")
		}
		if err != nil {
			data["Error"] = err.Error()
		} else {
			data["Target"] = target.Value
			data["TargetKind"] = target.Kind
			res, err := a.runLookup(r.Context(), "contacts", target)
			if err != nil {
				data["Error"] = err.Error()
			} else if b, e := json.Marshal(res); e == nil {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				data["Result"] = m
			}
		}
	}
	a.render(w, r, u, "report_tool", "Where to report", data)
}
