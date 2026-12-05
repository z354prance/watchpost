package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Intake & triage settings (Admin → Intake & triage):
//   - which registrars are ours, so cases are tagged our-registrar or
//     other-registrar from their RDAP lookups;
//   - how many working days each kind of request gets before it's due, for
//     cases opened from watched inboxes;
//   - how many working days until a follow-up to reply to internal mail.

type TriageSettings struct {
	OurRegistrars     string         // one per line: registrar name, or IANA ID
	DueDays           map[string]int // request type → working days (0: no due date)
	InternalReplyDays int            // 0: no reply follow-ups
	TrustedReporters  string         // one per line: an address, or a domain
}

// requestTypeOrder is the order the settings page lists request types in.
var requestTypeOrder = []string{"icann_notice", "law_enforcement", "legal_request", "data_request", "takedown_request", "abuse_report", "complaint"}

var requestTypeNames = map[string]string{
	"icann_notice": "ICANN Compliance notices", "law_enforcement": "Law-enforcement requests", "legal_request": "Legal requests", "data_request": "Data and disclosure requests",
	"takedown_request": "Takedown requests", "abuse_report": "Abuse reports", "complaint": "Complaints and everything else",
}

func (a *App) triageSettings(ctx context.Context) TriageSettings {
	s := TriageSettings{DueDays: map[string]int{}}
	var raw []byte
	a.db().QueryRowContext(ctx, `SELECT our_registrars, due_days, internal_reply_days, trusted_reporters FROM app_settings WHERE id=1`).Scan(&s.OurRegistrars, &raw, &s.InternalReplyDays, &s.TrustedReporters)
	json.Unmarshal(raw, &s.DueDays)
	if _, ok := s.DueDays["icann_notice"]; !ok {
		s.DueDays["icann_notice"] = 5 // when the notice doesn't state a reply-by date
	}
	return s
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9 ]+`)

// ourRegistrar says whether a registrar (by name or IANA ID) is in the list.
// Names match case-insensitively, ignoring punctuation and company suffixes
// like "LLC" or "Inc.", and a listed name also matches a longer one that
// contains it ("Epik" matches "Epik LLC").
func ourRegistrar(list, name, ianaID string) bool {
	norm := func(s string) string {
		s = nonAlnum.ReplaceAllString(strings.ToLower(s), " ")
		f := strings.Fields(s)
		var keep []string
		for _, w := range f {
			switch w {
			case "llc", "inc", "ltd", "limited", "corp", "corporation", "co", "gmbh", "sa", "sas", "bv", "pty", "plc", "the":
				continue
			}
			keep = append(keep, w)
		}
		return " " + strings.Join(keep, " ") + " "
	}
	n := norm(name)
	for _, line := range strings.Split(list, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := strconv.Atoi(line); err == nil {
			if ianaID != "" && strings.TrimSpace(ianaID) == line {
				return true
			}
			continue
		}
		if l := norm(line); strings.TrimSpace(l) != "" && strings.TrimSpace(n) != "" && strings.Contains(n, l) {
			return true
		}
	}
	return false
}

// caseRegistrar is the registrar of a case's domain from its newest
// "where to report" or RDAP lookup.
func (a *App) caseRegistrar(ctx context.Context, caseID int64, domain string) (name, iana string, ok bool) {
	var raw []byte
	if a.db().QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='contacts' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`,
		caseID, domain).Scan(&raw) == nil {
		var r struct {
			Parties []investigate.ReportParty `json:"parties"`
		}
		if json.Unmarshal(raw, &r) == nil {
			for _, p := range r.Parties {
				if p.Role == "registrar" && p.Name != "" {
					return p.Name, p.IANAID, true
				}
			}
		}
	}
	if a.db().QueryRowContext(ctx, `SELECT result FROM lookups WHERE case_id=$1 AND kind='rdap' AND status='done' AND target=$2 ORDER BY started_at DESC LIMIT 1`,
		caseID, domain).Scan(&raw) == nil {
		if n := registrarName(raw); n != "" {
			return n, "", true
		}
	}
	return "", "", false
}

// tagRegistrar tags a domain case our-registrar or other-registrar once its
// registrar is known, and keeps the tag current if the list or the
// registrar changes.
func (a *App) tagRegistrar(ctx context.Context, caseID int64, kind, target string) {
	if kind != "domain" {
		return
	}
	s := a.triageSettings(ctx)
	if strings.TrimSpace(s.OurRegistrars) == "" {
		return
	}
	name, iana, ok := a.caseRegistrar(ctx, caseID, investigate.RegisteredDomain(target))
	if !ok {
		name, iana, ok = a.caseRegistrar(ctx, caseID, target)
	}
	if !ok {
		return
	}
	want, drop := "other-registrar", "our-registrar"
	if ourRegistrar(s.OurRegistrars, name, iana) {
		want, drop = drop, want
	}
	db := a.db()
	db.ExecContext(ctx, `DELETE FROM case_tags WHERE case_id=$1 AND tag=$2`, caseID, drop)
	res, _ := db.ExecContext(ctx, `INSERT INTO case_tags VALUES ($1,$2) ON CONFLICT DO NOTHING`, caseID, want)
	if n, _ := res.RowsAffected(); n > 0 {
		what := "registered with " + name
		if iana != "" {
			what += " (IANA ID " + iana + ")"
		}
		db.ExecContext(ctx, `INSERT INTO events (case_id, actor_id, action, detail) VALUES ($1, NULL, 'tagged', $2)`, caseID, want+": "+what)
	}
}

// ------------------------------------------------------------ deadlines --

var (
	leWords    = regexp.MustCompile(`(?i)\b(law enforcement|police|polizei|policía|politie|gendarmerie|subpoena|court order|search warrant|warrant|emergency disclosure|preservation request|investigat(?:ion|ing) (?:request|unit)|cybercrime unit|fbi|europol|interpol|national crime agency)\b`)
	legalWords = regexp.MustCompile(`(?i)\b(legal hold|litigation hold|cease and desist|attorney|counsel|lawsuit|litigation|udrp|urs|arbitration|court|legal notice|legal request|summons|injunction)\b`)
	dataWords  = regexp.MustCompile(`(?i)\b(data request|disclosure request|request for disclosure|registrant data|registration data|whois data|personal data|gdpr|data subject|access request)\b`)
	// In the body only unmistakable phrases count: a forwarded phish that
	// pretends to be the police mustn't become a one-day law enforcement case.
	leStrong  = regexp.MustCompile(`(?i)\b(law enforcement request|subpoena|court order|search warrant|emergency disclosure|preservation request|mutual legal assistance|mlat)\b`)
	takeWords = regexp.MustCompile(`(?i)\b(takedown|take down|take-down|suspend|suspension|remove the (?:site|domain|content))\b`)
)

// requestType guesses the kind of request an email is, the way the AI
// write-up names them, before (or without) the AI.
func requestType(subject, text, from string, cats []string) string {
	all := subject + "\n" + text
	_, fromDomain, _ := strings.Cut(senderAddr(from), "@")
	switch {
	case isOfficialSender(fromDomain), leWords.MatchString(subject), leStrong.MatchString(text):
		return "law_enforcement"
	case dataWords.MatchString(all):
		return "data_request"
	case legalWords.MatchString(all) || (isInternal(senderAddr(from)) && strings.Contains(strings.ToLower(from), "legal")):
		return "legal_request"
	case takeWords.MatchString(all):
		return "takedown_request"
	case len(cats) > 0:
		return "abuse_report"
	}
	return "complaint"
}

var officialSender = regexp.MustCompile(`(?i)(^|\.)(gov|mil|police\.uk|gov\.[a-z]{2}|gv\.[a-z]{2}|gouv\.[a-z]{2}|gob\.[a-z]{2}|govt\.[a-z]{2}|polizei\.[a-z]{2,3}|police\.[a-z]{2,3}|justice\.[a-z]{2,3}|europol\.europa\.eu|fbi\.gov|ic3\.gov)$`)

func isOfficialSender(domain string) bool { return officialSender.MatchString(domain) }

// addWorkingDays counts n working days (Monday to Friday) from today in the
// team's time zone.
func addWorkingDays(from time.Time, n int) time.Time {
	d := from
	for n > 0 {
		d = d.AddDate(0, 0, 1)
		if wd := d.Weekday(); wd != time.Saturday && wd != time.Sunday {
			n--
		}
	}
	return d
}

// dueFor is the due date for a request type, or "" when none applies.
func (a *App) dueFor(s TriageSettings, kind string) string {
	n, ok := s.DueDays[kind]
	if !ok || n <= 0 {
		return ""
	}
	return addWorkingDays(time.Now().In(a.tz), n).Format("2006-01-02")
}

// internalReplyFollowup reminds the case's owner to answer internal mail.
func (a *App) internalReplyFollowup(ctx context.Context, caseID int64, subject, from string) {
	s := a.triageSettings(ctx)
	if s.InternalReplyDays <= 0 {
		return
	}
	due := addWorkingDays(time.Now().In(a.tz), s.InternalReplyDays).Format("2006-01-02")
	title := clip("Reply to “"+clip(investigate.StripSubjectPrefixes(subject), 100)+"” from "+fallback(from, "a colleague"), 300)
	var exists bool
	a.db().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM followups WHERE case_id=$1 AND title=$2 AND done_at IS NULL)`, caseID, title).Scan(&exists)
	if exists {
		return
	}
	a.db().ExecContext(ctx, `INSERT INTO followups (case_id, title, due_on, assignee_id) SELECT $1, $2, $3, assignee_id FROM cases WHERE id=$1`, caseID, title, due)
	a.event(ctx, caseID, 0, "reply needed", fmt.Sprintf("internal mail from %s; follow-up due %s", fallback(from, "a colleague"), due))
}

// --------------------------------------------------------- admin page ----

func (a *App) adminTriage(w http.ResponseWriter, r *http.Request, u *User) {
	s := a.triageSettings(r.Context())
	type row struct {
		Key, Name string
		Days      int
	}
	var rows []row
	for _, k := range requestTypeOrder {
		rows = append(rows, row{k, requestTypeNames[k], s.DueDays[k]})
	}
	var tagged struct{ Ours, Other int }
	a.db().QueryRowContext(r.Context(), `SELECT count(*) FILTER (WHERE tag='our-registrar'), count(*) FILTER (WHERE tag='other-registrar') FROM case_tags t JOIN cases c ON c.id=t.case_id`).
		Scan(&tagged.Ours, &tagged.Other)
	a.render(w, r, u, "admin_triage", "Intake & triage", map[string]any{"Section": "admin", "Admin": "triage", "S": s, "Rows": rows,
		"Tagged": tagged, "Internal": strings.Join(internalDomains(), ", ")})
}

func (a *App) adminTriageSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	defer http.Redirect(w, r, "/admin/triage", http.StatusSeeOther)
	var lines []string
	for _, l := range strings.Split(r.FormValue("our_registrars"), "\n") {
		if l = strings.TrimSpace(l); l != "" && len(lines) < 200 {
			lines = append(lines, clip(l, 200))
		}
	}
	var trusted []string
	for _, l := range strings.Split(r.FormValue("trusted_reporters"), "\n") {
		if l = strings.ToLower(strings.TrimSpace(l)); l != "" && len(trusted) < 500 {
			trusted = append(trusted, clip(l, 200))
		}
	}
	days := map[string]int{}
	for _, k := range requestTypeOrder {
		n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("due_" + k)))
		if err != nil || n < 0 || n > 60 {
			flashErr(w, "Working days must be whole numbers from 0 to 60 ("+requestTypeNames[k]+").")
			return
		}
		days[k] = n
	}
	reply, err := strconv.Atoi(strings.TrimSpace(r.FormValue("internal_reply_days")))
	if err != nil || reply < 0 || reply > 30 {
		flashErr(w, "Reply reminder days must be a whole number from 0 to 30.")
		return
	}
	q := `SELECT our_registrars, due_days, internal_reply_days, trusted_reporters FROM app_settings WHERE $1::int=1 LIMIT 1`
	before := a.snapshotRow(ctx, q, 1)
	dj, _ := json.Marshal(days)
	if _, err := a.db().ExecContext(ctx, `UPDATE app_settings SET our_registrars=$1, due_days=$2, internal_reply_days=$3, trusted_reporters=$5, updated_by=$4, updated_at=now() WHERE id=1`,
		strings.Join(lines, "\n"), dj, reply, u.ID, strings.Join(trusted, "\n")); err != nil {
		flashErr(w, "Could not save the settings.")
		return
	}
	a.configChange(ctx, u, "Intake", "Triage", before, a.snapshotRow(ctx, q, 1))
	// Re-tag open domain cases against the new list, in the background.
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		bctx, cancel := context.WithTimeout(a.bgCtx, 10*time.Minute)
		defer cancel()
		rows, err := a.db().QueryContext(bctx, `SELECT id, kind, target FROM cases WHERE kind='domain' AND status<>'closed' ORDER BY id DESC LIMIT 5000`)
		if err != nil {
			return
		}
		type c struct {
			id           int64
			kind, target string
		}
		var list []c
		for rows.Next() {
			var x c
			rows.Scan(&x.id, &x.kind, &x.target)
			list = append(list, x)
		}
		rows.Close()
		if len(lines) == 0 {
			a.db().ExecContext(bctx, `DELETE FROM case_tags WHERE tag IN ('our-registrar','other-registrar')`)
			return
		}
		for _, x := range list {
			a.tagRegistrar(bctx, x.id, x.kind, x.target)
		}
	}()
	flash(w, "Saved. Open domain cases are being re-tagged against the registrar list.")
}
