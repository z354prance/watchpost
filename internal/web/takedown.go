package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Takedown tracking rechecks a reported domain with passive lookups (DNS,
// RDAP and the network behind its addresses) and records when it stops
// resolving, goes on hold, stops being registered, or moves.

type TakedownWatch struct {
	CaseID      int64
	Target      string
	EveryHours  int
	StartedBy   string
	StartedAt   time.Time
	EndsAt      time.Time
	NextCheck   time.Time
	LastCheck   *time.Time
	Checks      int
	State       string
	Detail      string
	DownSince   *time.Time
	ConfirmedAt *time.Time
	StoppedAt   *time.Time
	StopReason  string
	Last        *tdSnapshot
}

func (w *TakedownWatch) Active() bool { return w != nil && w.StoppedAt == nil }

// tdSnapshot is what one check saw.
type tdSnapshot struct {
	DNSOK      bool     `json:"dns_ok"`
	Resolves   bool     `json:"resolves"`
	IPs        []string `json:"ips,omitempty"`
	CNAME      string   `json:"cname,omitempty"`
	NS         []string `json:"ns,omitempty"`
	RDAPOK     bool     `json:"rdap_ok"`
	Registered bool     `json:"registered"`
	Statuses   []string `json:"statuses,omitempty"`
	Registrar  string   `json:"registrar,omitempty"`
	Network    string   `json:"network,omitempty"`
}

var takedownEvery = []int{1, 3, 6, 12, 24}
var takedownDays = []int{7, 14, 30, 60}

// takedownTarget is the hostname to watch for a case, if it has one.
func takedownTarget(c *Case) (string, bool) {
	host := ""
	switch c.Kind {
	case "domain":
		host = c.Target
	case "url":
		if u, err := url.Parse(strings.TrimSpace(c.Target)); err == nil {
			host = u.Hostname()
		}
	case "email":
		if at := strings.LastIndex(c.Target, "@"); at > 0 {
			host = c.Target[at+1:]
		}
	}
	t, err := investigate.TargetFor("domain", host)
	if err != nil || t.Kind != "domain" {
		return "", false
	}
	return t.Value, true
}

func (a *App) takedownWatch(ctx context.Context, caseID int64) *TakedownWatch {
	var w TakedownWatch
	var last []byte
	var lastCheck, down, confirmed, stopped sql.NullTime
	err := a.db().QueryRowContext(ctx, `SELECT t.case_id, t.target, t.every_hours, COALESCE(`+who("u")+`,''), t.started_at, t.ends_at, t.next_check,
		t.last_check, t.checks, t.state, t.detail, t.down_since, t.confirmed_at, t.stopped_at, t.stop_reason, COALESCE(t.last,'null')
		FROM takedown_watches t LEFT JOIN users u ON u.id=t.started_by WHERE t.case_id=$1`, caseID).
		Scan(&w.CaseID, &w.Target, &w.EveryHours, &w.StartedBy, &w.StartedAt, &w.EndsAt, &w.NextCheck, &lastCheck, &w.Checks, &w.State, &w.Detail,
			&down, &confirmed, &stopped, &w.StopReason, &last)
	if err != nil {
		return nil
	}
	w.LastCheck, w.DownSince, w.ConfirmedAt, w.StoppedAt = nullTime(lastCheck), nullTime(down), nullTime(confirmed), nullTime(stopped)
	var snap tdSnapshot
	if json.Unmarshal(last, &snap) == nil && string(last) != "null" {
		w.Last = &snap
	}
	return &w
}

// startTakedown begins (or restarts) tracking for a case.
func (a *App) startTakedown(ctx context.Context, c *Case, u *User, every, days int) error {
	target, ok := takedownTarget(c)
	if !ok {
		return fmt.Errorf("takedown tracking needs a domain, URL or email address to check")
	}
	if !containsInt(takedownEvery, every) {
		every = 6
	}
	if !containsInt(takedownDays, days) {
		days = 30
	}
	_, err := a.db().ExecContext(ctx, `INSERT INTO takedown_watches (case_id, target, every_hours, started_by, ends_at, next_check)
		VALUES ($1,$2,$3,$4, now() + make_interval(days => $5), now())
		ON CONFLICT (case_id) DO UPDATE SET target=EXCLUDED.target, every_hours=EXCLUDED.every_hours, started_by=EXCLUDED.started_by,
			started_at=now(), ends_at=EXCLUDED.ends_at, next_check=now(), last_check=NULL, checks=0, state='pending', detail='',
			baseline=NULL, last=NULL, down_since=NULL, confirmed_at=NULL, stopped_at=NULL, stop_reason=''`, c.ID, target, every, u.ID, days)
	if err != nil {
		return err
	}
	a.event(ctx, c.ID, u.ID, "takedown tracking started", fmt.Sprintf("%s, every %d hour(s) for %d days", target, every, days))
	return nil
}

// autoTakedown starts tracking for a new case with a domain to check, unless
// it's already tracked. Every 6 hours for 30 days.
func (a *App) autoTakedown(ctx context.Context, caseID int64, kind, target string) {
	host, ok := takedownTarget(&Case{Kind: kind, Target: target})
	if !ok {
		return
	}
	res, err := a.db().ExecContext(ctx, `INSERT INTO takedown_watches (case_id, target, every_hours, ends_at, next_check, auto)
		VALUES ($1,$2,6, now() + interval '30 days', now() + interval '5 minutes', true) ON CONFLICT (case_id) DO NOTHING`, caseID, host)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			a.event(ctx, caseID, 0, "takedown tracking started", host+", automatically: every 6 hours for 30 days")
		}
	}
}

// takedownAfterShot asks Hydra for an "after" screenshot once a takedown is
// confirmed, so the case shows what the address gives now.
func (a *App) takedownAfterShot(ctx context.Context, caseID int64, host string) {
	if _, _, ok := hydraConfig(); !ok {
		return
	}
	var ref string
	var by sql.NullInt64
	if a.db().QueryRowContext(ctx, `SELECT ref, COALESCE(assignee_id, created_by) FROM cases WHERE id=$1`, caseID).Scan(&ref, &by) != nil {
		return
	}
	var id int64
	if a.db().QueryRowContext(ctx, `INSERT INTO hydra_captures (case_id, target, country, device, ref, requested_by)
		VALUES ($1,$2,$3,'desktop',$4,$5) RETURNING id`, caseID, host, hydraDefaultCountry(), ref+" · after takedown", by).Scan(&id) == nil {
		a.db().ExecContext(ctx, `UPDATE takedown_watches SET after_capture_id=$2 WHERE case_id=$1`, caseID, id)
		a.wakeHydra()
	}
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (a *App) takedownAction(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	dest := caseURL(c, "") + "#takedown"
	if r.FormValue("return") == "home" {
		dest = "/"
	}
	switch r.FormValue("action") {
	case "start":
		if err := a.startTakedown(ctx, c, u, int(formID(r.FormValue("every"))), int(formID(r.FormValue("days")))); err != nil {
			flashErr(w, err.Error())
		} else {
			flash(w, "Takedown tracking started. The first check runs within a minute.")
		}
	case "check":
		if !a.cache.Allow(ctx, fmt.Sprintf("takedown:check:%d", c.ID), 6, time.Hour) {
			flashErr(w, "Checked several times already this hour. The next scheduled check will run on time.")
			break
		}
		a.db().ExecContext(ctx, `UPDATE takedown_watches SET next_check=now() WHERE case_id=$1 AND stopped_at IS NULL`, c.ID)
		flash(w, "A check will run within a minute.")
	case "close":
		// A person agrees it's down: close the case as taken down.
		if c.Status == "closed" {
			break
		}
		a.db().ExecContext(ctx, `UPDATE takedown_watches SET reviewed_at=now(), reviewed_by=$2, stopped_at=COALESCE(stopped_at, now()) WHERE case_id=$1`, c.ID, u.ID)
		a.db().ExecContext(ctx, `UPDATE cases SET status='closed', outcome='Taken down', closed_at=now(), version=version+1, updated_at=now() WHERE id=$1`, c.ID)
		a.event(ctx, c.ID, u.ID, "closed", "Taken down: confirmed by "+u.Display()+" after takedown tracking")
		a.scheduleIndex(c.ID)
		flash(w, c.Ref+" closed as taken down.")
	case "notyet":
		// Not convinced: keep watching for another 14 days.
		a.db().ExecContext(ctx, `UPDATE takedown_watches SET reviewed_at=now(), reviewed_by=$2, stopped_at=NULL, stop_reason='', confirmed_at=NULL,
			down_since=NULL, state='pending', ends_at=GREATEST(ends_at, now() + interval '14 days'), next_check=now() + interval '1 hour' WHERE case_id=$1`, c.ID, u.ID)
		a.event(ctx, c.ID, u.ID, "takedown tracking resumed", "Not taken down yet, per "+u.Display()+"; checking again for 14 days")
		flash(w, "Tracking continues for "+c.Ref+".")
	case "seen":
		a.db().ExecContext(ctx, `UPDATE takedown_watches SET reviewed_at=now(), reviewed_by=$2 WHERE case_id=$1`, c.ID, u.ID)
		flash(w, "Noted.")
	case "stop":
		res, _ := a.db().ExecContext(ctx, `UPDATE takedown_watches SET stopped_at=now(), stop_reason='stopped' WHERE case_id=$1 AND stopped_at IS NULL`, c.ID)
		if n, _ := res.RowsAffected(); n > 0 {
			a.event(ctx, c.ID, u.ID, "takedown tracking stopped", "")
			flash(w, "Takedown tracking stopped.")
		}
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// runDueTakedowns claims due watches (safely across replicas) and checks them.
func (a *App) runDueTakedowns(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT t.case_id FROM takedown_watches t JOIN cases c ON c.id=t.case_id
		WHERE t.stopped_at IS NULL AND t.next_check <= now() ORDER BY t.next_check LIMIT 5 FOR UPDATE OF t SKIP LOCKED`)
	if err != nil {
		a.log.Printf("takedown: %v", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		// Push the next check out now, so no other replica picks it up while this one runs.
		tx.ExecContext(ctx, `UPDATE takedown_watches SET next_check = now() + make_interval(hours => every_hours) WHERE case_id=$1`, id)
	}
	if tx.Commit() != nil {
		return
	}
	for _, id := range ids {
		a.bg.Add(1)
		go func(id int64) {
			defer a.bg.Done()
			c, cancel := context.WithTimeout(a.bgCtx, 2*time.Minute)
			defer cancel()
			a.checkTakedown(c, id)
		}(id)
	}
}

// recordLookup runs one lookup now (no cache) and stores it with the case's lookups.
func (a *App) recordLookup(ctx context.Context, caseID int64, kind string, t investigate.Target) ([]byte, error) {
	var id int64
	if err := a.db().QueryRowContext(ctx, `INSERT INTO lookups (case_id, kind, target, takedown) VALUES ($1,$2,$3,true) RETURNING id`, caseID, kind, t.Value).Scan(&id); err != nil {
		return nil, err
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
	}
	var raw []byte
	status, msg := "done", ""
	if err != nil {
		status, msg = "failed", err.Error()
	} else {
		raw, _ = json.Marshal(result)
	}
	a.db().ExecContext(context.WithoutCancel(ctx), `UPDATE lookups SET status=$1, result=$2, error=$3, completed_at=now() WHERE id=$4`, status, raw, clip(msg, 1000), id)
	return raw, err
}

func (a *App) checkTakedown(ctx context.Context, caseID int64) {
	var target string
	var every int
	var state string
	var baseRaw, lastRaw []byte
	var endsAt time.Time
	if err := a.db().QueryRowContext(ctx, `SELECT target, every_hours, state, COALESCE(baseline,'null'), COALESCE(last,'null'), ends_at
		FROM takedown_watches WHERE case_id=$1 AND stopped_at IS NULL`, caseID).Scan(&target, &every, &state, &baseRaw, &lastRaw, &endsAt); err != nil {
		return
	}
	t, err := investigate.TargetFor("domain", target)
	if err != nil {
		return
	}
	cur := tdSnapshot{}
	if raw, err := a.recordLookup(ctx, caseID, "dns", t); err == nil {
		cur.DNSOK = true
		var d struct{ Records map[string][]string }
		json.Unmarshal(raw, &d)
		cur.IPs = append(append([]string{}, d.Records["A"]...), d.Records["AAAA"]...)
		sort.Strings(cur.IPs)
		if c := d.Records["CNAME"]; len(c) > 0 {
			cur.CNAME = c[0]
		}
		cur.NS = d.Records["NS"]
		cur.Resolves = len(cur.IPs) > 0 || cur.CNAME != ""
	}
	if raw, err := a.recordLookup(ctx, caseID, "rdap", t); err == nil {
		cur.RDAPOK, cur.Registered = true, true
		var rd struct{ Summary map[string]string }
		json.Unmarshal(raw, &rd)
		for _, s := range strings.Split(rd.Summary["status"], ",") {
			if s = strings.TrimSpace(s); s != "" {
				cur.Statuses = append(cur.Statuses, s)
			}
		}
		cur.Registrar = registrarName(raw)
	} else if strings.Contains(err.Error(), "No RDAP record found") {
		cur.RDAPOK, cur.Registered = true, false
	}
	if len(cur.IPs) > 0 {
		if addr, err := netip.ParseAddr(cur.IPs[0]); err == nil && investigate.IsPublic(addr) {
			if raw, err := a.recordLookup(ctx, caseID, "network", investigate.Target{Kind: "ip", Value: cur.IPs[0]}); err == nil {
				cur.Network = networkName(raw)
			}
		}
	}

	var base, prev *tdSnapshot
	if string(baseRaw) != "null" {
		base = &tdSnapshot{}
		json.Unmarshal(baseRaw, base)
	}
	if string(lastRaw) != "null" {
		prev = &tdSnapshot{}
		json.Unmarshal(lastRaw, prev)
	}
	newState, detail := evaluateTakedown(base, prev, cur)
	now := time.Now()
	snap, _ := json.Marshal(cur)
	db := a.db()
	ctx = context.WithoutCancel(ctx)
	baseline := any(nil)
	if base == nil && (cur.DNSOK || cur.RDAPOK) {
		baseline = snap
	}
	db.ExecContext(ctx, `UPDATE takedown_watches SET last=$1, last_check=now(), checks=checks+1, state=$2, detail=$3, baseline=COALESCE(baseline,$4) WHERE case_id=$5`,
		snap, newState, detail, baseline, caseID)

	switch {
	case newState == "down" && state == "down":
		// Two checks in a row agree: confirmed.
		db.ExecContext(ctx, `UPDATE takedown_watches SET confirmed_at=now(), stopped_at=now(), stop_reason='confirmed', reviewed_at=NULL WHERE case_id=$1`, caseID)
		a.event(ctx, caseID, 0, "takedown confirmed", detail+". Waiting for someone to confirm and close the case (My work → Appear taken down).")
		a.takedownAfterShot(ctx, caseID, target)
	case newState == "down":
		// Recheck within the hour to confirm.
		db.ExecContext(ctx, `UPDATE takedown_watches SET down_since=now(), next_check=LEAST(next_check, now() + interval '1 hour') WHERE case_id=$1`, caseID)
		a.event(ctx, caseID, 0, "takedown check: down", detail+". Rechecking within the hour to confirm.")
	case state == "down":
		db.ExecContext(ctx, `UPDATE takedown_watches SET down_since=NULL WHERE case_id=$1`, caseID)
		a.event(ctx, caseID, 0, "takedown check: back online", detail)
	case newState == "moved":
		a.event(ctx, caseID, 0, "takedown check: moved", detail)
	case newState == "live" && state == "pending":
		a.event(ctx, caseID, 0, "takedown check: live", detail)
	}
	if newState != "down" && now.After(endsAt) {
		db.ExecContext(ctx, `UPDATE takedown_watches SET stopped_at=now(), stop_reason='ended' WHERE case_id=$1 AND stopped_at IS NULL`, caseID)
		a.event(ctx, caseID, 0, "takedown tracking ended", "Tracking period finished; last seen: "+detail)
	}
}

// evaluateTakedown compares a check with the first one (base) and the
// previous one (prev). Only signals from lookups that worked are used, and a
// failed lookup never counts as "down".
func evaluateTakedown(base, prev *tdSnapshot, cur tdSnapshot) (string, string) {
	if !cur.DNSOK && !cur.RDAPOK {
		return "unknown", "DNS and RDAP were both unavailable, so nothing could be concluded"
	}
	if cur.RDAPOK {
		if !cur.Registered && (base == nil || base.Registered) {
			if base == nil {
				return "down", "The registry has no RDAP record for the domain"
			}
			return "down", "No longer registered: the registry has no RDAP record for the domain"
		}
		for _, s := range cur.Statuses {
			switch strings.ToLower(s) {
			case "client hold":
				return "down", "On registrar hold (client hold)"
			case "server hold":
				return "down", "On registry hold (server hold)"
			}
		}
	}
	if cur.DNSOK && !cur.Resolves {
		if base != nil && !base.Resolves {
			return "down", "Not resolving (it wasn't resolving when tracking started either)"
		}
		return "down", "No longer resolves in DNS"
	}
	ref := prev
	if ref == nil {
		ref = base
	}
	if ref != nil && cur.DNSOK && ref.DNSOK && ref.Resolves && cur.Resolves {
		switch {
		case cur.Network != "" && ref.Network != "" && cur.Network != ref.Network:
			return "moved", fmt.Sprintf("Moved to another network: %s (was %s)", cur.Network, ref.Network)
		case !overlaps(cur.IPs, ref.IPs) && len(cur.IPs) > 0 && len(ref.IPs) > 0:
			return "moved", fmt.Sprintf("Now resolves to %s (was %s)", strings.Join(cur.IPs, ", "), strings.Join(ref.IPs, ", "))
		}
	}
	parts := []string{}
	if cur.DNSOK && cur.Resolves {
		if len(cur.IPs) > 0 {
			parts = append(parts, "Resolves to "+strings.Join(firstN(cur.IPs, 3), ", "))
		} else {
			parts = append(parts, "Resolves (CNAME "+cur.CNAME+")")
		}
	} else if !cur.DNSOK {
		parts = append(parts, "DNS unavailable")
	}
	if cur.Network != "" {
		parts = append(parts, "on "+cur.Network)
	}
	if cur.RDAPOK && len(cur.Statuses) > 0 {
		parts = append(parts, "registry status: "+strings.Join(cur.Statuses, ", "))
	} else if !cur.RDAPOK {
		parts = append(parts, "RDAP unavailable")
	}
	return "live", strings.Join(parts, "; ")
}

func overlaps(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if set[x] {
			return true
		}
	}
	return false
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return append(append([]string{}, s[:n]...), fmt.Sprintf("+%d more", len(s)-n))
	}
	return s
}
