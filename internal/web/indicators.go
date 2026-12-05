package web

import (
	"context"
	"encoding/json"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Indicator is one domain, IP, URL, email address or SHA-256 seen on a case.
type Indicator struct {
	Kind, Value string
	Sources     []string
}

var indicatorKinds = []string{"domain", "ip", "url", "email", "sha256"}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// indicatorSet collects normalised indicators and where each came from.
type indicatorSet struct {
	m map[[2]string]map[string]bool
}

func newIndicatorSet() *indicatorSet { return &indicatorSet{m: map[[2]string]map[string]bool{}} }

func (s *indicatorSet) add(kind, raw, source string) {
	value, ok := normIndicator(kind, raw)
	if !ok {
		return
	}
	k := [2]string{kind, value}
	if s.m[k] == nil {
		if len(s.m) >= 2000 {
			return
		}
		s.m[k] = map[string]bool{}
	}
	s.m[k][source] = true
}

func (s *indicatorSet) list() []Indicator {
	out := make([]Indicator, 0, len(s.m))
	for k, src := range s.m {
		in := Indicator{Kind: k[0], Value: k[1]}
		for x := range src {
			in.Sources = append(in.Sources, x)
		}
		sort.Strings(in.Sources)
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// normIndicator returns the canonical form of an indicator, or false if it
// isn't one worth tracking (private IPs, malformed values, and so on).
func normIndicator(kind, raw string) (string, bool) {
	raw = investigate.Refang(raw)
	if raw == "" || len(raw) > 2000 {
		return "", false
	}
	switch kind {
	case "domain":
		d := strings.ToLower(strings.TrimSuffix(raw, "."))
		if _, err := netip.ParseAddr(d); err == nil || !strings.Contains(d, ".") || strings.ContainsAny(d, " /:@") {
			return "", false
		}
		if t, err := investigate.TargetFor("domain", d); err == nil && t.Kind == "domain" {
			return t.Value, true
		}
		return "", false
	case "ip":
		addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
		if err != nil {
			return "", false
		}
		if addr = addr.Unmap(); !investigate.IsPublic(addr) {
			return "", false
		}
		return addr.String(), true
	case "url":
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", false
		}
		u.Host = strings.ToLower(u.Host)
		u.Fragment = ""
		s := u.String()
		if len(s) > 500 {
			s = s[:500]
		}
		return s, true
	case "email":
		if a, err := mail.ParseAddress(raw); err == nil {
			raw = a.Address
		}
		raw = strings.ToLower(strings.Trim(raw, "<> "))
		at := strings.LastIndex(raw, "@")
		if at < 1 || at == len(raw)-1 || strings.ContainsAny(raw, " ,;") {
			return "", false
		}
		return raw, true
	case "sha256":
		h := strings.ToLower(raw)
		if !sha256Re.MatchString(h) {
			return "", false
		}
		return h, true
	}
	return "", false
}

// addTarget records a case target or other typed value, including the host
// part of URLs and the domain of email addresses.
func (s *indicatorSet) addTarget(kind, value, source string) {
	value = investigate.Refang(value)
	switch kind {
	case "domain", "ip", "email":
		s.add(kind, value, source)
		if kind == "email" {
			if at := strings.LastIndex(value, "@"); at > 0 {
				s.add("domain", value[at+1:], source)
			}
		}
	case "url":
		s.add("url", value, source)
		if u, err := url.Parse(strings.TrimSpace(value)); err == nil {
			h := u.Hostname()
			if _, err := netip.ParseAddr(h); err == nil {
				s.add("ip", h, source)
			} else {
				s.add("domain", h, source)
			}
		}
	}
}

// addEmailAnalysis records what an analysed message points at. Our own
// sent mail is never analysed this way, so these are the sender's details.
func (s *indicatorSet) addEmailAnalysis(raw []byte, source string) {
	var e struct {
		From        string   `json:"from"`
		ReplyTo     string   `json:"reply_to"`
		ReturnPath  string   `json:"return_path"`
		IPs         []string `json:"public_ips"`
		Links       []struct{ URL, Host string }
		Attachments []struct {
			SHA256 string `json:"sha256"`
		} `json:"attachments"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return
	}
	for _, a := range []string{e.From, e.ReplyTo, e.ReturnPath} {
		if a != "" {
			s.addTarget("email", a, source)
		}
	}
	for _, ip := range e.IPs {
		s.add("ip", ip, source)
	}
	for i, l := range e.Links {
		if i >= 200 {
			break
		}
		s.add("url", l.URL, source)
		s.addTarget("url", l.URL, source)
	}
	for _, a := range e.Attachments {
		s.add("sha256", a.SHA256, source+" attachment")
	}
}

var (
	indexMu      sync.Mutex
	indexPending = map[int64]bool{}
)

// scheduleIndex refreshes a case's indicators and providers shortly after a
// change. Several changes in a row are folded into one refresh.
func (a *App) scheduleIndex(caseID int64) {
	if caseID == 0 || a.bgCtx == nil {
		return
	}
	indexMu.Lock()
	if indexPending[caseID] {
		indexMu.Unlock()
		return
	}
	indexPending[caseID] = true
	indexMu.Unlock()
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		select {
		case <-time.After(2 * time.Second):
		case <-a.bgCtx.Done():
			return
		}
		indexMu.Lock()
		delete(indexPending, caseID)
		indexMu.Unlock()
		ctx, cancel := context.WithTimeout(a.bgCtx, 30*time.Second)
		defer cancel()
		a.indexCase(ctx, caseID)
	}()
}

// indexCase rebuilds the indicators and providers for one case from its
// target, subdomains, lookups, analysed emails and evidence files.
func (a *App) indexCase(ctx context.Context, caseID int64) {
	db := a.db()
	if db == nil {
		return
	}
	var kind, target string
	if err := db.QueryRowContext(ctx, `SELECT kind, target FROM case_rows WHERE id=$1`, caseID).Scan(&kind, &target); err != nil {
		return
	}
	s := newIndicatorSet()
	if kind != "complaint" {
		s.addTarget(kind, target, "Case target")
	}
	each := func(q string, f func(sc func(...any) error)) {
		rows, err := db.QueryContext(ctx, q, caseID)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			f(rows.Scan)
		}
	}
	each(`SELECT name FROM case_subdomains WHERE case_id=$1`, func(scan func(...any) error) {
		var n string
		scan(&n)
		s.add("domain", n, "Subdomain")
	})
	each(`SELECT DISTINCT target FROM lookups WHERE case_id=$1 AND status='done'`, func(scan func(...any) error) {
		var t string
		scan(&t)
		if _, err := netip.ParseAddr(t); err == nil {
			s.add("ip", t, "Looked up")
		} else {
			s.add("domain", t, "Looked up")
		}
	})
	each(`SELECT result FROM email_analyses WHERE case_id=$1`, func(scan func(...any) error) {
		var raw []byte
		scan(&raw)
		s.addEmailAnalysis(raw, "Email evidence")
	})
	each(`SELECT from_addr FROM emails WHERE case_id=$1 AND direction='received'`, func(scan func(...any) error) {
		var f string
		scan(&f)
		s.addTarget("email", f, "Reply received")
	})
	each(`SELECT sha256 FROM files WHERE case_id=$1 AND kind='evidence'`, func(scan func(...any) error) {
		var h string
		scan(&h)
		s.add("sha256", h, "Evidence file")
	})
	list := s.list()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	keepKinds := make([]string, 0, len(list))
	keepValues := make([]string, 0, len(list))
	for _, in := range list {
		keepKinds, keepValues = append(keepKinds, in.Kind), append(keepValues, in.Value)
		if _, err := tx.ExecContext(ctx, `INSERT INTO case_indicators (case_id, kind, value, sources) VALUES ($1,$2,$3,$4)
			ON CONFLICT (case_id, kind, value) DO UPDATE SET sources=EXCLUDED.sources`, caseID, in.Kind, in.Value, strings.Join(in.Sources, ", ")); err != nil {
			a.log.Printf("index case %d: %v", caseID, err)
			return
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM case_indicators WHERE case_id=$1 AND (kind, value) NOT IN (SELECT * FROM unnest($2::text[], $3::text[]))`,
		caseID, pqArray(keepKinds), pqArray(keepValues)); err != nil {
		a.log.Printf("index case %d: %v", caseID, err)
		return
	}

	providers := a.caseProviderNames(ctx, caseID, kind, target)
	tx.ExecContext(ctx, `DELETE FROM case_providers WHERE case_id=$1`, caseID)
	for _, p := range providers {
		tx.ExecContext(ctx, `INSERT INTO case_providers (case_id, role, name) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, caseID, p[0], p[1])
	}
	if err := tx.Commit(); err != nil {
		a.log.Printf("index case %d: %v", caseID, err)
	}
	a.tagRegistrar(ctx, caseID, kind, target)
	a.indexSignals(ctx, caseID, kind, target)
}

// caseProviderNames finds the registrar of the case's domain and the
// network (AS name) hosting it, from the newest successful lookups.
func (a *App) caseProviderNames(ctx context.Context, caseID int64, kind, target string) [][2]string {
	var out [][2]string
	host := ""
	switch kind {
	case "domain", "ip":
		host = target
	case "url":
		if u, err := url.Parse(target); err == nil {
			host = u.Hostname()
		}
	case "email":
		if at := strings.LastIndex(target, "@"); at > 0 {
			host = target[at+1:]
		}
	}
	t, err := investigate.TargetFor("domain", host)
	if err != nil {
		return nil
	}
	db := a.db()
	var raw []byte
	if t.Kind == "domain" {
		if db.QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='rdap' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`, caseID, t.Value).Scan(&raw) == nil {
			if name := registrarName(raw); name != "" {
				out = append(out, [2]string{"registrar", name})
			}
		}
	}
	// The hosting network: the case IP itself, or the addresses its DNS pointed at.
	ips := map[string]bool{}
	if t.Kind == "ip" {
		ips[t.Value] = true
	} else if db.QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='dns' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`, caseID, t.Value).Scan(&raw) == nil {
		var d struct{ Records map[string][]string }
		if json.Unmarshal(raw, &d) == nil {
			for _, ip := range append(d.Records["A"], d.Records["AAAA"]...) {
				ips[ip] = true
			}
		}
	}
	seen := map[string]bool{}
	for ip := range ips {
		if db.QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='network' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`, caseID, ip).Scan(&raw) != nil {
			continue
		}
		if name := networkName(raw); name != "" && !seen[name] {
			seen[name] = true
			out = append(out, [2]string{"network", name})
		}
	}
	return out
}

// registrarName pulls the registrar's name out of a stored RDAP result.
func registrarName(raw []byte) string {
	var r struct{ Entities []string }
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	for _, e := range r.Entities {
		roles, rest, ok := strings.Cut(e, ": ")
		if !ok {
			continue
		}
		for _, role := range strings.Split(roles, "/") {
			if role == "registrar" {
				name, _, _ := strings.Cut(rest, " <")
				return strings.TrimSpace(name)
			}
		}
	}
	return ""
}

// networkName returns the AS name (or number) from a stored network lookup.
func networkName(raw []byte) string {
	var n struct {
		Mappings []struct {
			ASN    string `json:"asn"`
			ASName string `json:"as_name"`
		} `json:"mappings"`
	}
	if json.Unmarshal(raw, &n) != nil || len(n.Mappings) == 0 {
		return ""
	}
	m := n.Mappings[0]
	if m.ASName != "" {
		name := m.ASName
		// Team Cymru names look like "EXAMPLE-AS Example Hosting, US".
		if i := strings.LastIndex(name, ", "); i > 0 && len(name)-i <= 4 {
			name = name[:i]
		}
		return strings.TrimSpace(name)
	}
	if m.ASN != "" {
		return "AS" + strings.TrimPrefix(m.ASN, "AS")
	}
	return ""
}

// indexAll refreshes every case once after startup, slowly, so data from
// before indicators existed (or from an older version) is picked up.
func (a *App) indexAll(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	rows, err := db.QueryContext(ctx, `SELECT id FROM case_rows ORDER BY id DESC`)
	if err != nil {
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
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		a.indexCase(c, id)
		cancel()
	}
}
