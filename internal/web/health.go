package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// How old a successful lookup can be before it's flagged as out of date, and
// how long one can run before it's treated as stuck (the server may have
// restarted while it was running).
const (
	lookupStaleAfter = 7 * 24 * time.Hour
	lookupStuckAfter = 3 * time.Minute
)

type HealthCell struct {
	Kind     string
	State    string // current, stale, failed, stuck, running, missing
	LookupID int64
	At       *time.Time
	Error    string
}

type HealthTarget struct {
	Target string
	Role   string // "Case target", "Subdomain", "Also looked up"
	Cells  []HealthCell
	Retry  int // cells a retry would rerun
}

type LookupHealth struct {
	Targets                                  []HealthTarget
	Current, Stale, Failed, Missing, Running int
	Retry                                    int
}

func (h LookupHealth) Problems() int { return h.Stale + h.Failed + h.Missing }

// expectedKinds is what a complete set of lookups looks like for a target.
func expectedKinds(t investigate.Target) []string {
	if t.Kind == "ip" {
		return []string{"dns", "rdap", "network", "reputation"}
	}
	return []string{"dns", "rdap"}
}

func needsRetry(state string) bool {
	return state == "failed" || state == "stuck" || state == "stale" || state == "missing"
}

// lookupHealth summarises the newest lookup of each kind for each target on
// the case. lookups must be newest first, as a.lookups returns them.
func lookupHealth(c *Case, lookups []Lookup, subs []Subdomain, now time.Time) LookupHealth {
	type key struct{ target, kind string }
	latest := map[key]Lookup{}
	order := []string{}
	seenTarget := map[string]bool{}
	for _, l := range lookups {
		k := key{l.Target, l.Kind}
		if _, ok := latest[k]; !ok {
			latest[k] = l
		}
		if !seenTarget[l.Target] {
			seenTarget[l.Target] = true
			order = append(order, l.Target)
		}
	}
	var targets []HealthTarget
	done := map[string]bool{}
	add := func(t investigate.Target, role string, kinds []string) {
		if done[t.Value] {
			return
		}
		done[t.Value] = true
		ht := HealthTarget{Target: t.Value, Role: role}
		for _, kind := range kinds {
			cell := HealthCell{Kind: kind, State: "missing"}
			if l, ok := latest[key{t.Value, kind}]; ok {
				cell.LookupID = l.ID
				at := l.StartedAt
				cell.At = &at
				switch {
				case l.Status == "running" && now.Sub(l.StartedAt) > lookupStuckAfter:
					cell.State = "stuck"
				case l.Status == "running":
					cell.State = "running"
				case l.Status == "failed":
					cell.State, cell.Error = "failed", l.Error
				case now.Sub(l.StartedAt) > lookupStaleAfter:
					cell.State = "stale"
				default:
					cell.State = "current"
				}
			}
			if needsRetry(cell.State) {
				ht.Retry++
			}
			ht.Cells = append(ht.Cells, cell)
		}
		targets = append(targets, ht)
	}
	if c.Kind != "complaint" {
		if t, err := investigate.TargetFor(c.Kind, c.Target); err == nil {
			add(t, "Case target", expectedKinds(t))
		}
	}
	for _, s := range subs {
		if t, err := investigate.TargetFor("domain", s.Name); err == nil {
			add(t, "Subdomain", []string{"dns"})
		}
	}
	// Other indicators someone looked up: only judge the kinds that were run.
	for _, v := range order {
		if done[v] {
			continue
		}
		var kinds []string
		for k := range latest {
			if k.target == v {
				kinds = append(kinds, k.kind)
			}
		}
		sort.Slice(kinds, func(i, j int) bool { return kindOrder(kinds[i]) < kindOrder(kinds[j]) })
		if t, err := investigate.TargetFor("domain", v); err == nil {
			add(t, "Also looked up", kinds)
		}
	}
	h := LookupHealth{Targets: targets}
	for _, t := range targets {
		h.Retry += t.Retry
		for _, c := range t.Cells {
			switch c.State {
			case "current":
				h.Current++
			case "stale":
				h.Stale++
			case "failed", "stuck":
				h.Failed++
			case "missing":
				h.Missing++
			case "running":
				h.Running++
			}
		}
	}
	return h
}

func kindOrder(k string) int {
	return map[string]int{"dns": 0, "rdap": 1, "network": 2, "reputation": 3, "contacts": 4}[k]
}

// lookupRetry reruns every lookup that failed, got stuck, is out of date or
// was never run, for one target or for all of them.
func (a *App) lookupRetry(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	dest := caseURL(c, "investigation") + "#health"
	h := lookupHealth(c, a.lookups(ctx, c.ID), a.subdomains(ctx, c.ID), time.Now())
	only := strings.TrimSpace(r.FormValue("target"))
	type job struct {
		target string
		kinds  []string
	}
	var jobs []job
	n := 0
	for _, t := range h.Targets {
		if only != "" && t.Target != only {
			continue
		}
		if addr, err := netip.ParseAddr(t.Target); err == nil && !investigate.IsPublic(addr) {
			continue
		}
		var kinds []string
		for _, cell := range t.Cells {
			if needsRetry(cell.State) {
				kinds = append(kinds, cell.Kind)
			}
		}
		if len(kinds) > 0 {
			jobs = append(jobs, job{t.Target, kinds})
			n += len(kinds)
		}
	}
	if n == 0 {
		flash(w, "Nothing to retry: every lookup is current or still running.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if n > 30 {
		flashErr(w, fmt.Sprintf("That would start %d lookups. Retry one target at a time.", n))
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if !a.cache.Allow(ctx, fmt.Sprintf("lookup:user:%d", u.ID), 20, time.Minute) ||
		!a.cache.Allow(ctx, fmt.Sprintf("lookup:case:%d", c.ID), 40, time.Hour) {
		flashErr(w, "Too many lookups in a short time. Wait a minute and try again.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	// Close out stuck rows so they don't look like they're still going.
	a.db().ExecContext(ctx, `UPDATE lookups SET status='failed', error='Interrupted before it finished (for example by a restart); retried.', completed_at=now()
		WHERE case_id=$1 AND status='running' AND started_at < now() - make_interval(secs => $2)`, c.ID, lookupStuckAfter.Seconds())
	var desc []string
	for _, j := range jobs {
		a.startLookupsFor(c.ID, j.target, u.ID, j.kinds, 0)
		desc = append(desc, strings.Join(j.kinds, ", ")+" for "+j.target)
	}
	a.event(ctx, c.ID, u.ID, "lookups retried", strings.Join(desc, "; "))
	flash(w, fmt.Sprintf("Started %d lookup(s).", n))
	http.Redirect(w, r, dest, http.StatusSeeOther)
}
