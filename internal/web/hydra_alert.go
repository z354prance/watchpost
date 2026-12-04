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
