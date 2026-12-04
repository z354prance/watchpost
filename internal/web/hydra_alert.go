package web

import (
	"context"
	"time"
)

// Hydra down alert. The Hydra loop checks the capture server's health every
// couple of minutes. After a few failed checks in a row (unreachable, or its
// VPN tunnel reported down) a banner appears: on every page for
// administrators, and on Hydra and case pages for everyone. One slow answer
// never raises it, and it clears on the first good check.

const (
	hydraAlertEvery = 2 * time.Minute
	hydraAlertAfter = 3 // failed checks in a row
)

type hydraWatch struct {
	lastCheck time.Time
	fails     int
	since     time.Time
}

// HydraAlert is what the banner says.
type HydraAlert struct {
	Text  string
	Since time.Time
}

// hydraWatchTick runs from the Hydra loop goroutine only.
func (a *App) hydraWatchTick(ctx context.Context) {
	if time.Since(a.hydraWatch.lastCheck) < hydraAlertEvery {
		return
	}
	a.hydraWatch.lastCheck = time.Now()
	if _, _, ok := hydraConfig(); !ok {
		a.hydraAlert.Store(nil)
		return
	}
	h, errText := a.hydraHealth(ctx, true)
	problem := ""
	switch {
	case h == nil:
		problem = "Hydra's capture server isn't answering (" + clip(errText, 120) + "). New captures wait in Watchpost and are sent when it's back."
	case h.TunnelDown():
		problem = "Hydra's VPN tunnel is down, so captures will fail until it reconnects. Check the server (systemctl status wg-quick@mullvad)."
	}
	if problem == "" {
		if a.hydraWatch.fails >= hydraAlertAfter {
			a.log.Printf("hydra: capture server is healthy again")
		}
		a.hydraWatch.fails = 0
		a.hydraAlert.Store(nil)
		return
	}
	if a.hydraWatch.fails == 0 {
		a.hydraWatch.since = time.Now()
	}
	a.hydraWatch.fails++
	if a.hydraWatch.fails == hydraAlertAfter {
		a.log.Printf("hydra: %s", problem)
	}
	if a.hydraWatch.fails >= hydraAlertAfter {
		a.hydraAlert.Store(&HydraAlert{Text: problem, Since: a.hydraWatch.since})
	}
}

// hydraAlertFor says whether this page should show the banner.
func (a *App) hydraAlertFor(u *User, section string) *HydraAlert {
	al := a.hydraAlert.Load()
	if al == nil || u == nil {
		return nil
	}
	if u.IsAdmin() || section == "hydra" || section == "cases" {
		return al
	}
	return nil
}

// HydraProgress is the "what's happening" line on the Hydra page.
type HydraProgress struct {
	Now, Line, Sending int
	Workers            int
	AvgS               int
	LeftMin            int // rough minutes until everything is done
}

func (a *App) hydraProgress(ctx context.Context) *HydraProgress {
	p := &HydraProgress{}
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='queued' AND started_at IS NOT NULL),
		count(*) FILTER (WHERE status='queued' AND started_at IS NULL), count(*) FILTER (WHERE status='pending')
		FROM hydra_captures WHERE status IN ('pending','queued')`).Scan(&p.Now, &p.Line, &p.Sending)
	// How long captures have been taking lately, from the server's own timings.
	var avg float64
	a.db().QueryRowContext(ctx, `SELECT COALESCE(avg((result->>'duration_s')::float), 0) FROM (
		SELECT result FROM hydra_captures WHERE result ? 'duration_s' AND finished_at > now() - interval '2 days'
		ORDER BY finished_at DESC LIMIT 50) r`).Scan(&avg)
	p.AvgS = int(avg + 0.5)
	if p.AvgS == 0 {
		p.AvgS = 60
	}
	p.Workers = 3
	if h, _ := a.hydraHealth(ctx, false); h != nil && h.Workers > 0 {
		p.Workers = h.Workers
	}
	left := p.Now + p.Line + p.Sending
	rounds := (left + p.Workers - 1) / p.Workers
	p.LeftMin = (rounds*p.AvgS + 59) / 60
	return p
}
