package web

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/pdf"
)

func (a *App) exports(ctx context.Context, caseID int64) []Export {
	rows, err := a.db().QueryContext(ctx, `SELECT x.id, x.kind, x.name, x.size, x.sha256, x.scope, `+who("u")+`, x.created_at
		FROM exports x LEFT JOIN users u ON u.id=x.created_by WHERE x.case_id=$1 ORDER BY x.created_at DESC`, caseID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Export
	for rows.Next() {
		var e Export
		rows.Scan(&e.ID, &e.Kind, &e.Name, &e.Size, &e.SHA256, &e.Scope, &e.By, &e.CreatedAt)
		out = append(out, e)
	}
	return out
}

// snapshot is everything recorded on a case, as exported in case.json.
type snapshot struct {
	Case           *Case                `json:"case"`
	ExportedAt     time.Time            `json:"exported_at"`
	ExportedBy     string               `json:"exported_by"`
	Notes          []Note               `json:"notes"`
	Decisions      []Decision           `json:"decisions"`
	Lookups        []Lookup             `json:"lookups"`
	Emails         []EmailRec           `json:"email_analyses"`
	Files          []FileRec            `json:"evidence_manifest"`
	Correspondence []Email              `json:"correspondence"`
	Communications []Communication      `json:"other_contact"`
	Letters        []Letter             `json:"letters"`
	Followups      []Followup           `json:"followups"`
	Escalations    []Escalation         `json:"escalations"`
	Links          []LinkedCase         `json:"linked_cases"`
	Policies       []LibraryItem        `json:"policies"`
	Citations      map[int64][]Citation `json:"decision_citations"`
	Subdomains     []Subdomain          `json:"subdomains"`
	Events         []Event              `json:"activity"`
}

func (a *App) snapshot(ctx context.Context, c *Case, u *User) snapshot {
	s := snapshot{Case: c, ExportedAt: time.Now().UTC(), ExportedBy: u.Display() + " <" + u.Email + ">",
		Notes: a.notes(ctx, c.ID, 0), Decisions: a.decisions(ctx, c.ID), Lookups: a.lookups(ctx, c.ID), Emails: a.emails(ctx, c.ID),
		Files: a.filesAll(ctx, c.ID), Correspondence: a.caseEmails(ctx, c.ID), Communications: a.communications(ctx, c.ID), Letters: a.letters(ctx, c.ID),
		Followups:   a.followups(ctx, "WHERE f.case_id=$1 ORDER BY f.due_on", c.ID),
		Escalations: a.escalations(ctx, "WHERE e.case_id=$1 ORDER BY e.created_at", c.ID), Links: a.links(ctx, c.ID),
		Policies: a.caseLibrary(ctx, c.ID), Citations: a.citations(ctx, c.ID), Subdomains: a.subdomains(ctx, c.ID),
		Events: a.events(ctx, "WHERE e.case_id=$1 ORDER BY e.created_at", c.ID)}
	// Lookups keep their raw RDAP documents in the JSON export.
	for i := range s.Lookups {
		if len(s.Lookups[i].Raw) > 0 {
			if s.Lookups[i].Result == nil {
				s.Lookups[i].Result = map[string]any{}
			}
			s.Lookups[i].Result["raw"] = json.RawMessage(s.Lookups[i].Raw)
			s.Lookups[i].Raw = nil
		}
	}
	return s
}

type selection struct {
	all       bool
	summary   bool
	notes     map[string]bool
	decisions map[string]bool
	comms     map[string]bool
	emails    map[string]bool
	originals map[string]bool
	lookups   map[string]bool
	files     map[string]bool
}

func set(vals []string) map[string]bool {
	m := map[string]bool{}
	for _, v := range vals {
		m[v] = true
	}
	return m
}

func (s selection) has(m map[string]bool, id int64) bool { return s.all || m[fmt.Sprint(id)] }

func (a *App) reportPDF(s snapshot, sel selection) []byte {
	c := s.Case
	d := pdf.New("Case " + c.Ref)
	title := "Case report"
	if !sel.all {
		title = "Selected-content report"
	}
	d.Small(strings.ToUpper(title))
	d.Title(c.Ref + ": " + c.Title)
	d.Small(fmt.Sprintf("Prepared by %s on %s (%s)", s.ExportedBy, s.ExportedAt.In(a.tz).Format("January 2, 2006 3:04 PM"), a.tz))
	if !sel.all {
		d.Small("This report contains only the records chosen by the preparer. Unselected records, raw lookup data, email analyses and original files are omitted. Selected text is not redacted.")
	}
	d.Rule()
	if sel.all || sel.summary {
		d.Heading("Case details")
		d.KV("Type", c.Kind)
		d.KV("Target", c.Target)
		d.KV("Status", c.Status+map[bool]string{true: " (" + c.Outcome + ")", false: ""}[c.Outcome != ""])
		d.KV("Priority", c.Priority)
		d.KV("Assigned to", fallback(c.Assignee, "Unassigned"))
		d.KV("Reported by", c.Reporter)
		d.KV("Opened", c.CreatedAt.In(a.tz).Format("Jan 2, 2006 3:04 PM")+" by "+c.CreatedBy)
		if c.DueOn != "" {
			d.KV("Due", c.DueOn)
		}
		if len(c.Tags) > 0 {
			d.KV("Tags", strings.Join(c.Tags, ", "))
		}
		if c.Summary != "" {
			d.Space(4)
			d.Bold("Summary")
			d.Text(c.Summary)
		}
	}
	ts := func(t time.Time) string { return t.In(a.tz).Format("Jan 2, 2006 3:04 PM") }

	var notes []Note
	for _, n := range s.Notes {
		if sel.has(sel.notes, n.ID) {
			notes = append(notes, n)
		}
	}
	if len(notes) > 0 || sel.all {
		d.Heading("Investigator notes")
		if len(notes) == 0 {
			d.Small("None recorded.")
		}
		for _, n := range notes {
			d.Small(n.Author + " · " + ts(n.CreatedAt) + map[bool]string{true: " · pinned", false: ""}[n.Pinned])
			d.Text(n.Body)
			d.Space(4)
		}
	}
	var decisions []Decision
	for _, x := range s.Decisions {
		if sel.has(sel.decisions, x.ID) {
			decisions = append(decisions, x)
		}
	}
	if len(decisions) > 0 || sel.all {
		d.Heading("Decisions")
		if len(decisions) == 0 {
			d.Small("None recorded.")
		}
		for _, x := range decisions {
			d.Small(x.Category + " · " + x.Author + " · " + ts(x.CreatedAt))
			d.Text(x.Rationale)
			for _, ci := range s.Citations[x.ID] {
				d.Small(fmt.Sprintf("Cites: %s (version %d)", ci.Title, ci.Version))
			}
			d.Space(4)
		}
	}
	if sel.all && len(s.Policies) > 0 {
		d.Heading("Policies and guidelines")
		for _, p := range s.Policies {
			d.Bold(fmt.Sprintf("%s (%s, version %d)", p.Title, p.Category, p.Version))
			if p.Relevance != "" {
				d.Text("Relevance: " + p.Relevance)
			}
			if p.SourceURL != "" {
				d.Small(p.SourceURL)
			}
			d.Space(3)
		}
	}
	var lookups []Lookup
	for _, l := range s.Lookups {
		if sel.has(sel.lookups, l.ID) {
			lookups = append(lookups, l)
		}
	}
	if len(lookups) > 0 || sel.all {
		d.Heading("Lookups")
		if len(lookups) == 0 {
			d.Small("None recorded.")
		}
		for _, l := range lookups {
			d.Small(fmt.Sprintf("%s for %s · %s · requested by %s · %s", lookupKinds[l.Kind], l.Target, l.Status, l.By, ts(l.StartedAt)))
			if l.Error != "" {
				d.Text("Unavailable: " + l.Error)
			}
			writeResult(d, l.Result, "")
			d.Space(4)
		}
	}
	if sel.all {
		d.Heading("Email analyses")
		if len(s.Emails) == 0 {
			d.Small("None recorded.")
		}
		for _, e := range s.Emails {
			d.Small(e.FileName + " · analysed " + ts(e.CreatedAt) + " · header claims are unverified")
			for _, k := range []string{"subject", "from", "reply_to", "return_path", "date", "message_id"} {
				if v, _ := e.Result[k].(string); v != "" {
					d.KV(k, v)
				}
			}
			for _, k := range []string{"authentication", "public_ips", "domains"} {
				if v, ok := e.Result[k].([]any); ok && len(v) > 0 {
					var parts []string
					for _, x := range v {
						parts = append(parts, fmt.Sprint(x))
					}
					d.KV(k, strings.Join(parts, ", "))
				}
			}
			if v, ok := e.Result["links"].([]any); ok {
				d.KV("links", fmt.Sprint(len(v)))
			}
			if v, ok := e.Result["attachments"].([]any); ok {
				for _, x := range v {
					m, _ := x.(map[string]any)
					d.Mono(fmt.Sprintf("attachment %v (%v, %v bytes) sha256 %v", m["name"], m["type"], m["size"], m["sha256"]))
				}
			}
			d.Space(4)
		}
	}
	var mails []Email
	for _, m := range s.Correspondence {
		if sel.has(sel.emails, m.ID) {
			mails = append(mails, m)
		}
	}
	if len(mails) > 0 || sel.all {
		d.Heading("Correspondence")
		if len(mails) == 0 {
			d.Small("No emails or letters recorded.")
		}
		for _, t := range threads(mails) {
			d.Space(2)
			d.Bold("Conversation: " + fallback(t.Subject, "(no subject)"))
			for _, m := range t.Messages {
				kind := "Received"
				if m.Sent() {
					kind = "Sent"
					if m.LetterID > 0 {
						kind = "Sent (letter, " + m.Channel + ")"
					}
				}
				d.Small(fmt.Sprintf("%s · %s · From %s · To %s%s", kind, ts(m.SentAt), fallback(m.From, "—"), fallback(m.To, "—"),
					map[bool]string{true: " · Cc " + m.Cc, false: ""}[m.Cc != ""]))
				d.Indented(m.Fresh(), pdf.Style{Size: 9.5}, 10)
				for _, at := range m.Attachments {
					d.Indented(fmt.Sprintf("Attachment: %s (%s, %d bytes) SHA-256 %s", at.Name, at.Type, at.Size, at.SHA256), pdf.Style{Size: 8, Gray: true}, 10)
				}
				d.Space(4)
			}
		}
	}
	var comms []Communication
	for _, m := range s.Communications {
		if sel.has(sel.comms, m.ID) {
			comms = append(comms, m)
		}
	}
	if len(comms) > 0 || sel.all {
		d.Heading("Other contact")
		if len(comms) == 0 {
			d.Small("None recorded.")
		}
		for _, m := range comms {
			line := fmt.Sprintf("%s %s · %s · %s · recorded by %s", strings.Title(m.Direction), m.Channel, fallback(m.Counterparty, "—"), ts(m.OccurredAt), m.By)
			d.Small(line)
			if m.Subject != "" {
				d.Bold(m.Subject)
			}
			if m.Body != "" {
				d.Text(m.Body)
			}
			if m.ResponseDue != "" {
				d.Small("Reply expected by " + m.ResponseDue + map[bool]string{true: " · reply received", false: ""}[m.RespondedAt != nil])
			}
			d.Space(4)
		}
	}
	var files []FileRec
	for _, f := range s.Files {
		if sel.has(sel.files, f.ID) {
			files = append(files, f)
		}
	}
	if len(files) > 0 || sel.all {
		d.Heading("Evidence manifest")
		if len(files) == 0 {
			d.Small("No files.")
		}
		for _, f := range files {
			d.Bold(f.Name)
			d.Small(fmt.Sprintf("%s · %s · added by %s · %s", f.ContentType, formatBytes(f.Size), f.Uploader, ts(f.CreatedAt)))
			if f.Description != "" {
				d.Text(f.Description)
			}
			d.Mono("SHA-256 " + f.SHA256)
			d.Space(3)
		}
	}
	if sel.all {
		d.Heading("Letters sent")
		any := false
		for _, l := range s.Letters {
			if l.Status == "sent" {
				any = true
				d.Small(fmt.Sprintf("Sent %s by %s to %s · PDF SHA-256 %s", ts(*l.SentAt), l.SentBy, fallback(l.Recipient, "—"), l.PDFSHA))
				d.Bold(l.Subject)
				d.Text(l.Body)
				d.Space(4)
			}
		}
		if !any {
			d.Small("None.")
		}
		d.Heading("Follow-ups and escalations")
		for _, f := range s.Followups {
			state := "open"
			if f.DoneAt != nil {
				state = "done " + ts(*f.DoneAt) + " by " + f.DoneBy
			}
			d.Text(fmt.Sprintf("Follow-up due %s: %s (%s)", f.DueOn, f.Title, state))
		}
		for _, e := range s.Escalations {
			d.Text(fmt.Sprintf("Escalation by %s to %s on %s: %s (%s%s)", e.RaisedBy, fallback(e.To, "administrators"), ts(e.CreatedAt), e.Reason, e.Status,
				map[bool]string{true: ": " + e.Resolution, false: ""}[e.Resolution != ""]))
		}
		if len(s.Followups)+len(s.Escalations) == 0 {
			d.Small("None.")
		}
		if len(s.Links) > 0 {
			d.Heading("Linked cases")
			for _, l := range s.Links {
				d.Text(l.Ref + " · " + l.Title + " (" + l.Status + ")" + map[bool]string{true: " — " + l.Note, false: ""}[l.Note != ""])
			}
		}
		d.Heading("Activity history")
		for _, e := range s.Events {
			d.Indented(ts(e.CreatedAt)+" · "+e.Actor+" · "+e.Action+map[bool]string{true: ": " + e.Detail, false: ""}[e.Detail != ""], pdf.Style{Size: 8.5}, 0)
		}
	}
	return d.Bytes()
}

func writeResult(d *pdf.Doc, v any, prefix string) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch inner := t[k].(type) {
			case map[string]any, []any:
				d.Indented(prefix+k+":", pdf.Style{Size: 9, Bold: true}, 0)
				writeResult(d, inner, prefix+"  ")
			default:
				d.Indented(prefix+k+": "+fmt.Sprint(inner), pdf.Style{Size: 9}, 0)
			}
		}
	case []any:
		for _, x := range t {
			switch x.(type) {
			case map[string]any:
				writeResult(d, x, prefix+"- ")
			default:
				d.Indented(prefix+"- "+fmt.Sprint(x), pdf.Style{Size: 9}, 0)
			}
		}
	}
}

func (a *App) exportCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	if !a.cache.Allow(ctx, fmt.Sprintf("export:%d", u.ID), 10, time.Minute) {
		flashErr(w, "Too many exports in a short time. Wait a minute.")
		http.Redirect(w, r, caseURL(c, "exports"), http.StatusSeeOther)
		return
	}
	s := a.snapshot(ctx, c, u)
	stamp := time.Now().UTC().Format("20060102-150405")
	kind := r.FormValue("kind")
	var data []byte
	var name, scope string
	switch kind {
	case "pdf":
		data = a.reportPDF(s, selection{all: true})
		name, scope = fmt.Sprintf("%s-report-%s.pdf", c.Ref, stamp), "Complete case report"
	case "zip":
		var err error
		data, err = a.caseZIP(ctx, s)
		if err != nil {
			a.fail(w, err)
			return
		}
		name, scope = fmt.Sprintf("%s-complete-%s.zip", c.Ref, stamp), "Complete case: report, case.json, original evidence and sent letters, with SHA256SUMS"
	case "selected":
		sel := selection{summary: r.FormValue("summary") == "on", notes: set(r.Form["note"]), decisions: set(r.Form["decision"]),
			comms: set(r.Form["comm"]), emails: set(r.Form["email"]), lookups: set(r.Form["lookup"]), files: set(r.Form["file"])}
		n := len(sel.notes) + len(sel.decisions) + len(sel.comms) + len(sel.emails) + len(sel.lookups) + len(sel.files)
		if n == 0 && !sel.summary {
			flashErr(w, "Choose at least one item for the selected report.")
			http.Redirect(w, r, caseURL(c, "exports"), http.StatusSeeOther)
			return
		}
		data = a.reportPDF(s, sel)
		sel.originals = set(r.Form["original"])
		if len(sel.originals) > 0 {
			if r.FormValue("originals_ok") != "on" {
				flashErr(w, "Confirm that you're sharing unredacted original files.")
				http.Redirect(w, r, caseURL(c, "exports"), http.StatusSeeOther)
				return
			}
			zipData, err := a.selectedZIP(ctx, c, data, sel.originals)
			if err != nil {
				flashErr(w, err.Error())
				http.Redirect(w, r, caseURL(c, "exports"), http.StatusSeeOther)
				return
			}
			data = zipData
			kind = "zip"
		}
		var parts []string
		if sel.summary {
			parts = append(parts, "case details")
		}
		for label, m := range map[string]map[string]bool{"notes": sel.notes, "decisions": sel.decisions, "other contacts": sel.comms, "emails": sel.emails, "lookups": sel.lookups, "evidence entries": sel.files} {
			if len(m) > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", len(m), label))
			}
		}
		if len(sel.originals) > 0 {
			parts = append(parts, fmt.Sprintf("%d original files", len(sel.originals)))
		}
		sort.Strings(parts)
		ext := "pdf"
		if kind == "zip" {
			ext = "zip"
		}
		name, scope = fmt.Sprintf("%s-selected-%s.%s", c.Ref, stamp, ext), "Selected: "+strings.Join(parts, ", ")
	default:
		http.Redirect(w, r, caseURL(c, "exports"), http.StatusSeeOther)
		return
	}
	sum := sha256.Sum256(data)
	var id int64
	if err := a.db().QueryRowContext(ctx, `INSERT INTO exports (case_id, kind, name, size, sha256, scope, data, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		c.ID, kind, name, len(data), hex.EncodeToString(sum[:]), scope, data, u.ID).Scan(&id); err != nil {
		a.fail(w, err)
		return
	}
	a.event(ctx, c.ID, u.ID, "exported", name+" ("+scope+")")
	flash(w, "Export ready: "+name)
	http.Redirect(w, r, caseURL(c, "exports"), http.StatusSeeOther)
}

func (a *App) caseZIP(ctx context.Context, s snapshot) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var sums []string
	add := func(name string, data []byte, modified time.Time) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: modified}
		f, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+name)
		return nil
	}
	now := time.Now()
	if err := add("report.pdf", a.reportPDF(s, selection{all: true}), now); err != nil {
		return nil, err
	}
	js, _ := json.MarshalIndent(s, "", "  ")
	if err := add("case.json", js, now); err != nil {
		return nil, err
	}
	used := map[string]bool{}
	rows, err := a.db().QueryContext(ctx, `SELECT id, kind, name, sha256, data, created_at FROM files WHERE case_id=$1 ORDER BY id`, s.Case.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var kind, name, sum string
		var data []byte
		var at time.Time
		if err := rows.Scan(&id, &kind, &name, &sum, &data, &at); err != nil {
			rows.Close()
			return nil, err
		}
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != sum {
			rows.Close()
			return nil, fmt.Errorf("evidence %q no longer matches its recorded SHA-256; export stopped", name)
		}
		dir := map[string]string{"evidence": "evidence/", "email": "email/", "correspondence": "correspondence/"}[kind]
		path := fmt.Sprintf("%s%d-%s", dir, id, cleanName(name))
		if used[path] {
			path = fmt.Sprintf("%s%d-%d-%s", dir, id, len(used), cleanName(name))
		}
		used[path] = true
		if err := add(path, data, at); err != nil {
			rows.Close()
			return nil, err
		}
	}
	rows.Close()
	lrows, err := a.db().QueryContext(ctx, `SELECT id, pdf, sent_at FROM letters WHERE case_id=$1 AND status='sent' AND pdf IS NOT NULL`, s.Case.ID)
	if err == nil {
		for lrows.Next() {
			var id int64
			var data []byte
			var at time.Time
			lrows.Scan(&id, &data, &at)
			add(fmt.Sprintf("letters/letter-%d.pdf", id), data, at)
		}
		lrows.Close()
	}
	// The exact policy wording each decision cited.
	if prows, err := a.db().QueryContext(ctx, `SELECT DISTINCT v.library_id, v.version, v.title, v.body, v.created_at FROM decision_citations dc
		JOIN decisions d ON d.id=dc.decision_id JOIN library_versions v ON v.library_id=dc.library_id AND v.version=dc.version
		WHERE d.case_id=$1 ORDER BY v.library_id, v.version`, s.Case.ID); err == nil {
		for prows.Next() {
			var lid int64
			var ver int
			var title, body string
			var at time.Time
			prows.Scan(&lid, &ver, &title, &body, &at)
			add(fmt.Sprintf("policies/policy-%d-v%d.txt", lid, ver), []byte(fmt.Sprintf("%s\nVersion %d, saved %s\n\n%s\n", title, ver, at.Format(time.RFC3339), body)), at)
		}
		prows.Close()
	}
	readme := fmt.Sprintf(`Case export: %s
Exported %s by %s

report.pdf    Readable report of every record on the case.
case.json     The same records as structured data, including raw RDAP responses.
evidence/     Original uploaded files, byte-for-byte as uploaded.
email/        Original email messages imported for analysis.
correspondence/  Original .eml files of emails sent and replies received.
letters/      The exact PDFs recorded when letters were marked as sent.
policies/     The exact text of each policy version cited in a decision.
SHA256SUMS    SHA-256 of every file above. Check with: sha256sum -c SHA256SUMS

Original files are untrusted. Do not open attachments or follow links from
them outside a safe environment.
`, s.Case.Ref, s.ExportedAt.Format(time.RFC3339), s.ExportedBy)
	add("README.txt", []byte(readme), now)
	f, err := zw.CreateHeader(&zip.FileHeader{Name: "SHA256SUMS", Method: zip.Deflate, Modified: now})
	if err != nil {
		return nil, err
	}
	f.Write([]byte(strings.Join(sums, "\n") + "\n"))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (a *App) exportDownload(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var name, kind string
	var data []byte
	if err := a.db().QueryRowContext(r.Context(), `SELECT name, kind, data FROM exports WHERE id=$1 AND case_id=$2`, formID(r.PathValue("id")), c.ID).Scan(&name, &kind, &data); err != nil {
		a.fail(w, errNotFound)
		return
	}
	ctype := "application/pdf"
	if kind == "zip" {
		ctype = "application/zip"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "private, no-store")
	a.event(r.Context(), c.ID, u.ID, "downloaded export", name)
	w.Write(data)
}

// selectedZIP bundles a selected-content report with chosen original files,
// a manifest and checksums. Each original is re-hashed before it is added.
func (a *App) selectedZIP(ctx context.Context, c *Case, report []byte, ids map[string]bool) ([]byte, error) {
	if len(ids) > 50 {
		return nil, fmt.Errorf("choose at most 50 original files")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var sums []string
	type entry struct {
		Path, Name, SHA256, AddedBy string
		Size                        int64
		AddedAt                     time.Time
	}
	var manifest []entry
	add := func(name string, data []byte) error {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return err
		}
		f.Write(data)
		h := sha256.Sum256(data)
		sums = append(sums, hex.EncodeToString(h[:])+"  "+name)
		return nil
	}
	add("selected-report.pdf", report)
	var total int64
	for idStr := range ids {
		var name, sum, by string
		var data []byte
		var at time.Time
		err := a.db().QueryRowContext(ctx, `SELECT f.name, f.sha256, f.data, `+who("u")+`, f.created_at FROM files f LEFT JOIN users u ON u.id=f.uploaded_by
			WHERE f.id=$1 AND f.case_id=$2`, formID(idStr), c.ID).Scan(&name, &sum, &data, &by, &at)
		if err != nil {
			return nil, fmt.Errorf("a selected file is no longer on this case")
		}
		h := sha256.Sum256(data)
		if hex.EncodeToString(h[:]) != sum {
			return nil, fmt.Errorf("%q no longer matches its recorded SHA-256; nothing was exported", name)
		}
		total += int64(len(data))
		if total > 100<<20 {
			return nil, fmt.Errorf("selected originals are limited to 100 MiB in total")
		}
		path := fmt.Sprintf("originals/%d-%s", formID(idStr), cleanName(name))
		add(path, data)
		manifest = append(manifest, entry{path, name, sum, by, int64(len(data)), at})
	}
	mj, _ := json.MarshalIndent(map[string]any{"case": c.Ref, "created": time.Now().UTC(), "files": manifest}, "", "  ")
	add("sharing-manifest.json", mj)
	add("README.txt", []byte("Selected-content export for "+c.Ref+".\n\nselected-report.pdf  the chosen records\noriginals/           unredacted original files exactly as stored\nSHA256SUMS           check with: sha256sum -c SHA256SUMS\n\nOriginals are untrusted: email files and attachments may be malicious.\n"))
	f, _ := zw.CreateHeader(&zip.FileHeader{Name: "SHA256SUMS", Method: zip.Deflate, Modified: time.Now()})
	f.Write([]byte(strings.Join(sums, "\n") + "\n"))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
