package web

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Pre-checks for Mail review: as a report arrives, the reported domain is
// looked up passively (DNS and registration data; the site itself is never
// contacted) so the reviewer sees its registrar, age and whether it resolves
// before deciding. Failures say "unavailable", never a clean result.

type Precheck struct {
	Checked    time.Time `json:"checked"`
	Resolves   *bool     `json:"resolves,omitempty"` // nil: DNS unavailable
	IPs        []string  `json:"ips,omitempty"`
	NS         []string  `json:"ns,omitempty"`
	Registrar  string    `json:"registrar,omitempty"`
	Ours       bool      `json:"ours,omitempty"`
	Registered string    `json:"registered,omitempty"` // date
	Status     string    `json:"status,omitempty"`
	RDAPFailed bool      `json:"rdap_failed,omitempty"`
}

// AgeDays is how long ago the domain was registered, or -1.
func (p *Precheck) AgeDays() int {
	if p == nil || p.Registered == "" {
		return -1
	}
	t, err := time.Parse("2006-01-02", p.Registered)
	if err != nil {
		return -1
	}
	return int(time.Since(t).Hours() / 24)
}

// OnHold says whether the registry status puts the domain on hold.
func (p *Precheck) OnHold() bool {
	return p != nil && (strings.Contains(strings.ToLower(p.Status), "hold"))
}

func (a *App) reviewPrecheckLater(id int64, kind, target string) {
	if kind != "domain" || target == "" {
		return
	}
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		ctx, cancel := context.WithTimeout(a.bgCtx, 45*time.Second)
		defer cancel()
		pc := a.precheck(ctx, target)
		b, _ := json.Marshal(pc)
		a.db().ExecContext(ctx, `UPDATE mail_review SET precheck=$2 WHERE id=$1`, id, b)
	}()
}

func (a *App) precheck(ctx context.Context, domain string) Precheck {
	pc := Precheck{Checked: time.Now()}
	t, err := investigate.TargetFor("domain", domain)
	if err != nil {
		return pc
	}
	if res, err := a.tools.DNS(ctx, t); err == nil && len(res.Errors) == 0 {
		ips := append(append([]string{}, res.Records["A"]...), res.Records["AAAA"]...)
		yes := len(ips) > 0
		pc.Resolves = &yes
		pc.IPs = firstNStr(ips, 6)
		pc.NS = firstNStr(res.Records["NS"], 4)
	}
	if res, err := a.tools.RDAP(ctx, t); err == nil {
		raw, _ := json.Marshal(res)
		pc.Registrar = registrarName(raw)
		pc.Status = res.Summary["status"]
		if d := res.Summary["event: registration"]; len(d) >= 10 {
			pc.Registered = d[:10]
		}
		if pc.Registrar != "" {
			pc.Ours = ourRegistrar(a.triageSettings(ctx).OurRegistrars, pc.Registrar, "")
		}
	} else {
		pc.RDAPFailed = true
	}
	return pc
}
