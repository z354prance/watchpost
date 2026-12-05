package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/z354prance/watchpost/internal/investigate"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/pdf"
)

// channels are how a letter was delivered. Emails themselves are saved by
// uploading the .eml, so the manual contact log uses otherChannels.
var channels = []string{"email", "web form", "postal letter", "other"}
var otherChannels = []string{"phone", "web form", "postal letter", "chat", "in person", "other"}

func (a *App) communications(ctx context.Context, caseID int64) []Communication {
	rows, err := a.db().QueryContext(ctx, `SELECT m.id, m.direction, m.channel, m.counterparty, m.subject, m.body, m.occurred_at,
		COALESCE(m.response_due::text,''), m.responded_at, COALESCE(m.letter_id,0), `+who("u")+`
		FROM communications m LEFT JOIN users u ON u.id=m.recorded_by WHERE m.case_id=$1 ORDER BY m.occurred_at DESC`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Communication
	for rows.Next() {
		var m Communication
		var resp sql.NullTime
		rows.Scan(&m.ID, &m.Direction, &m.Channel, &m.Counterparty, &m.Subject, &m.Body, &m.OccurredAt, &m.ResponseDue, &resp, &m.LetterID, &m.By)
		m.RespondedAt = nullTime(resp)
		out = append(out, m)
	}
	return out
}

func (a *App) parseWhen(s string) time.Time {
	if t, err := time.ParseInLocation("2006-01-02T15:04", s, a.tz); err == nil {
		return t
	}
	return time.Now()
}

func (a *App) communicationCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	dir := r.FormValue("direction")
	ch := r.FormValue("channel")
	if (dir != "inbound" && dir != "outbound") || !oneOf(ch, otherChannels) {
		flashErr(w, "Choose a direction and channel.")
		http.Redirect(w, r, caseURL(c, "correspondence"), http.StatusSeeOther)
		return
	}
	var due any
	if d := r.FormValue("response_due"); d != "" {
		if _, err := time.Parse("2006-01-02", d); err == nil && dir == "outbound" {
			due = d
		}
	}
	who := clip(r.FormValue("counterparty"), 300)
	subject := clip(r.FormValue("subject"), 300)
	a.db().ExecContext(r.Context(), `INSERT INTO communications (case_id, direction, channel, counterparty, subject, body, occurred_at, response_due, recorded_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, c.ID, dir, ch, who, subject, clip(r.FormValue("body"), 50000), a.parseWhen(r.FormValue("occurred_at")), due, u.ID)
	verb := map[string]string{"inbound": "received from", "outbound": "sent to"}[dir]
	a.event(r.Context(), c.ID, u.ID, "communication", fmt.Sprintf("%s %s %s: %s", ch, verb, who, subject))
	if due != nil {
		a.db().ExecContext(r.Context(), `INSERT INTO followups (case_id, title, due_on, created_by) VALUES ($1,$2,$3,$4)`,
			c.ID, "Expect a reply from "+fallback(who, "the recipient")+" ("+fallback(subject, ch)+")", due, u.ID)
	}
	flash(w, "Communication recorded.")
	http.Redirect(w, r, caseURL(c, "correspondence"), http.StatusSeeOther)
}

func fallback(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func (a *App) communicationResponded(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var who string
	err := a.db().QueryRowContext(r.Context(), `UPDATE communications SET responded_at=now() WHERE id=$1 AND case_id=$2 AND responded_at IS NULL RETURNING counterparty`,
		formID(r.PathValue("id")), c.ID).Scan(&who)
	if err == nil {
		a.event(r.Context(), c.ID, u.ID, "reply received", fallback(who, "recipient")+" replied")
	}
	http.Redirect(w, r, caseURL(c, "correspondence"), http.StatusSeeOther)
}

func (a *App) templates(ctx context.Context, activeOnly bool) []Template {
	q := `SELECT COALESCE(t.letterhead_id,0), t.id, t.name, t.subject, t.body, t.active, t.updated_at, COALESCE(` + who("u") + `,'Starter template') FROM letter_templates t LEFT JOIN users u ON u.id=t.updated_by`
	if activeOnly {
		q += ` WHERE t.active`
	}
	rows, err := a.db().QueryContext(ctx, q+` ORDER BY t.active DESC, t.name`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Template
	for rows.Next() {
		var t Template
		rows.Scan(&t.LetterheadID, &t.ID, &t.Name, &t.Subject, &t.Body, &t.Active, &t.UpdatedAt, &t.By)
		out = append(out, t)
	}
	return out
}

const letterheadCols = `id, name, is_default, active, org_name, address, contact, COALESCE(logo, ''::bytea), logo_type`

func scanLetterhead(sc interface{ Scan(...any) error }) (Letterhead, error) {
	var l Letterhead
	err := sc.Scan(&l.ID, &l.Name, &l.IsDefault, &l.Active, &l.OrgName, &l.Address, &l.Contact, &l.Logo, &l.LogoType)
	l.HasLogo = len(l.Logo) > 0
	return l, err
}

// letterhead returns the chosen letterhead, or the default one when id is 0
// or no longer exists.
func (a *App) letterhead(ctx context.Context, id int64) Letterhead {
	if id > 0 {
		if l, err := scanLetterhead(a.db().QueryRowContext(ctx, `SELECT `+letterheadCols+` FROM letterheads WHERE id=$1`, id)); err == nil {
			return l
		}
	}
	l, _ := scanLetterhead(a.db().QueryRowContext(ctx, `SELECT `+letterheadCols+` FROM letterheads ORDER BY is_default DESC, id LIMIT 1`))
	return l
}

func (a *App) letterheads(ctx context.Context, activeOnly bool) []Letterhead {
	rows, err := a.db().QueryContext(ctx, `SELECT `+letterheadCols+` FROM letterheads WHERE active OR NOT $1 ORDER BY is_default DESC, name`, activeOnly)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Letterhead
	for rows.Next() {
		if l, err := scanLetterhead(rows); err == nil {
			l.Logo = nil
			out = append(out, l)
		}
	}
	return out
}

// fill replaces the allowlisted {{fields}}; anything else is left as typed.
func (a *App) fill(text string, c *Case, u *User, lh Letterhead, recipient string) string {
	return strings.NewReplacer(
		"{{case.ref}}", c.Ref, "{{case.title}}", c.Title, "{{case.target}}", c.Target, "{{case.kind}}", c.Kind,
		"{{org.name}}", fallback(lh.OrgName, "[organization name]"), "{{investigator.name}}", u.Display(),
		"{{investigator.email}}", u.Email, "{{today}}", time.Now().In(a.tz).Format("January 2, 2006"),
		"{{recipient}}", fallback(recipient, "[recipient]"),
	).Replace(text)
}

func (a *App) letters(ctx context.Context, caseID int64) []Letter {
	rows, err := a.db().QueryContext(ctx, `SELECT COALESCE(l.letterhead_id,0), l.id, l.case_id, COALESCE(l.template_id,0), COALESCE(l.thread_id,0), l.recipient, l.subject, l.body, l.status, l.pdf_sha256,
		l.pdf IS NOT NULL, `+who("u")+`, l.created_at, l.updated_at, l.sent_at, COALESCE(`+who("s")+`,'')
		FROM letters l LEFT JOIN users u ON u.id=l.created_by LEFT JOIN users s ON s.id=l.sent_by WHERE l.case_id=$1 ORDER BY l.created_at DESC`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Letter
	for rows.Next() {
		var l Letter
		var sent sql.NullTime
		rows.Scan(&l.LetterheadID, &l.ID, &l.CaseID, &l.TemplateID, &l.ThreadID, &l.Recipient, &l.Subject, &l.Body, &l.Status, &l.PDFSHA, &l.HasPDF, &l.By, &l.CreatedAt, &l.UpdatedAt, &sent, &l.SentBy)
		l.SentAt = nullTime(sent)
		out = append(out, l)
	}
	return out
}

func (a *App) letterFor(w http.ResponseWriter, r *http.Request, c *Case) *Letter {
	for _, l := range a.letters(r.Context(), c.ID) {
		if fmt.Sprint(l.ID) == r.PathValue("id") {
			return &l
		}
	}
	a.fail(w, errNotFound)
	return nil
}

func (a *App) letterCreate(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	lhID := formID(r.FormValue("letterhead"))
	var tid any
	tplID := formID(r.FormValue("template"))
	var tplSubject, tplBody string
	if tplID > 0 {
		for _, t := range a.templates(r.Context(), true) {
			if t.ID == tplID {
				tplSubject, tplBody, tid = t.Subject, t.Body, tplID
				if lhID == 0 {
					lhID = t.LetterheadID
				}
			}
		}
	}
	if lhID == 0 {
		// Cases from a watched inbox start on that inbox's letterhead.
		lhID = c.LetterheadID
	}
	lh := a.letterhead(r.Context(), lhID)
	recipient := clip(r.FormValue("recipient"), 300)
	subject, body := "Regarding "+fallback(c.Target, c.Title), "Hello "+fallback(recipient, "[recipient]")+",\n\n\n\nRegards,\n"+u.Display()+"\n"+lh.OrgName
	var threadArg any
	if tid := formID(r.FormValue("thread")); tid > 0 {
		// Replying inside a conversation: address it to the last person who
		// wrote to us and quote their message, like a mail client would.
		for _, t := range threads(a.caseEmails(r.Context(), c.ID)) {
			if t.ID != tid {
				continue
			}
			threadArg = tid
			last := t.Last
			for _, m := range t.Messages {
				if !m.Sent() {
					last = m
				}
			}
			if recipient == "" {
				if last.Sent() {
					recipient = last.To
				} else {
					recipient = last.From
				}
			}
			subject = "Re: " + subjectPrefixRe.ReplaceAllString(t.Subject, "")
			quoted := ""
			for _, line := range strings.Split(strings.TrimSpace(last.Fresh()), "\n") {
				quoted += "> " + line + "\n"
			}
			body = "Hello " + fallback(recipient, "[recipient]") + ",\n\n\n\nRegards,\n" + u.Display() + "\n" + lh.OrgName +
				"\n\nOn " + last.SentAt.In(a.tz).Format("Jan 2, 2006 at 3:04 PM") + ", " + last.Sender() + " wrote:\n" + quoted
		}
	}
	if tid != nil {
		subject, body = tplSubject, tplBody
	}
	var id int64
	err := a.db().QueryRowContext(r.Context(), `INSERT INTO letters (case_id, template_id, thread_id, recipient, subject, body, created_by, letterhead_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		c.ID, tid, threadArg, recipient, a.fill(subject, c, u, lh, recipient), a.fill(body, c, u, lh, recipient), u.ID, lh.ID).Scan(&id)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.event(r.Context(), c.ID, u.ID, "letter drafted", "to "+fallback(recipient, "(no recipient yet)"))
	http.Redirect(w, r, fmt.Sprintf("/cases/%s/letters/%d", c.Ref, id), http.StatusSeeOther)
}

func (a *App) letterView(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	l := a.letterFor(w, r, c)
	if l == nil {
		return
	}
	lh := a.letterhead(r.Context(), l.LetterheadID)
	_, canTrack := takedownTarget(c)
	a.render(w, r, u, "letter", "Letter · "+c.Ref, map[string]any{"Blanks": letterBlanks(l), "CanTrack": canTrack && !a.takedownWatch(r.Context(), c.ID).Active(), "Section": "cases", "Case": c, "Letter": l, "Letterhead": lh, "Letterheads": a.letterheads(r.Context(), true), "AIReady": l.Status == "draft" && a.aiAvailable(r.Context(), u),
		"SentMatches": a.pendingSentMatches(r.Context(), l.ID),
		"Channels":    channels})
}

func (a *App) letterSave(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	l := a.letterFor(w, r, c)
	if l == nil {
		return
	}
	if l.Status != "draft" {
		flashErr(w, "This letter was recorded as sent and can no longer be edited.")
	} else {
		lhID := l.LetterheadID
		if v := formID(r.FormValue("letterhead")); v > 0 {
			lhID = a.letterhead(r.Context(), v).ID
		}
		a.db().ExecContext(r.Context(), `UPDATE letters SET recipient=$1, subject=$2, body=$3, letterhead_id=$4, updated_at=now() WHERE id=$5 AND status='draft'`,
			clip(r.FormValue("recipient"), 300), clip(r.FormValue("subject"), 300), clip(r.FormValue("body"), 30000), lhID, l.ID)
		flash(w, "Draft saved.")
	}
	http.Redirect(w, r, fmt.Sprintf("/cases/%s/letters/%d", c.Ref, l.ID), http.StatusSeeOther)
}

func (a *App) renderLetter(ctx context.Context, c *Case, l *Letter, sentAt time.Time) []byte {
	lh := a.letterhead(ctx, l.LetterheadID)
	d := pdf.New(strings.TrimPrefix(lh.OrgName+" · "+c.Ref, " · "))
	logoHasName := false
	if lh.HasLogo {
		logoHasName = d.Logo(lh.Logo, 200, 48)
	}
	if lh.OrgName != "" && !logoHasName {
		d.Indented(lh.OrgName, pdf.Style{Size: 14, Bold: true}, 0)
	} else if lh.OrgName != "" {
		d.Indented(lh.OrgName, pdf.Style{Size: 11, Bold: true}, 0)
	}
	if lh.Address != "" {
		d.Small(lh.Address)
	}
	if lh.Contact != "" {
		d.Small(lh.Contact)
	}
	d.Rule()
	d.Text(sentAt.In(a.tz).Format("January 2, 2006"))
	d.Space(6)
	if l.Recipient != "" {
		d.Text("To: " + l.Recipient)
	}
	d.Text("Reference: " + c.Ref)
	d.Space(6)
	d.Bold(l.Subject)
	d.Space(8)
	d.Text(l.Body)
	return d.Bytes()
}

// letterPrompt matches a [bracketed prompt] left for the investigator to fill
// in or delete; letterField matches a template field that wasn't filled.
var (
	letterPrompt = regexp.MustCompile(`\[[^\]\r\n]+\]`)
	letterField  = regexp.MustCompile(`\{\{\s*[a-z_.]+\s*\}\}`)
)

// letterBlanks lists what still has to be filled in before a draft can be
// exported or recorded as sent.
func letterBlanks(l *Letter) []string {
	text := l.Subject + "\n" + l.Body
	seen := map[string]bool{}
	var out []string
	for _, m := range append(letterPrompt.FindAllString(text, -1), letterField.FindAllString(text, -1)...) {
		if !seen[m] && len(out) < 20 {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func (a *App) letterPDF(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	l := a.letterFor(w, r, c)
	if l == nil {
		return
	}
	var data []byte
	name := fmt.Sprintf("%s-letter-%d.pdf", c.Ref, l.ID)
	if l.Status == "sent" {
		// The exact PDF recorded when the letter was sent.
		a.db().QueryRowContext(r.Context(), `SELECT pdf FROM letters WHERE id=$1`, l.ID).Scan(&data)
	} else {
		if len(letterBlanks(l)) > 0 {
			flashErr(w, "Replace or delete every [bracketed prompt] and template field before exporting the PDF.")
			http.Redirect(w, r, fmt.Sprintf("/cases/%s/letters/%d", c.Ref, l.ID), http.StatusSeeOther)
			return
		}
		data = a.renderLetter(r.Context(), c, l, time.Now())
		name = fmt.Sprintf("%s-letter-%d-DRAFT.pdf", c.Ref, l.ID)
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Write(data)
}

func (a *App) letterSent(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	l := a.letterFor(w, r, c)
	if l == nil {
		return
	}
	dest := fmt.Sprintf("/cases/%s/letters/%d", c.Ref, l.ID)
	if l.Status != "draft" {
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if len(letterBlanks(l)) > 0 {
		flashErr(w, "Replace or delete every [bracketed prompt] and template field before recording the letter as sent.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if r.FormValue("confirm") != "on" {
		flashErr(w, "Tick the box to confirm you sent this exact saved text.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	ch := r.FormValue("channel")
	if !oneOf(ch, channels) {
		ch = "email"
	}
	var due string
	if d := r.FormValue("response_due"); d != "" {
		if _, err := time.Parse("2006-01-02", d); err == nil {
			due = d
		}
	}
	sum, err := a.recordLetterSent(r.Context(), c, l, u.ID, u.Display()+" <"+u.Email+">", time.Now(), ch, due)
	if err == errAlreadySent {
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.event(r.Context(), c.ID, u.ID, "letter sent", fmt.Sprintf("by %s to %s: %s (PDF SHA-256 %s)", ch, fallback(l.Recipient, "recipient"), l.Subject, sum))
	msg := "Recorded as sent. The letter is locked, its PDF is kept, and it now appears in the conversation."
	if r.FormValue("track") == "on" {
		if tw := a.takedownWatch(r.Context(), c.ID); !tw.Active() {
			if err := a.startTakedown(r.Context(), c, u, 6, 30); err == nil {
				msg += " Takedown tracking started."
			}
		}
	}
	flash(w, msg)
	var eid int64
	a.db().QueryRowContext(r.Context(), `SELECT id FROM emails WHERE letter_id=$1`, l.ID).Scan(&eid)
	http.Redirect(w, r, fmt.Sprintf("/cases/%s/emails/%d#m%d", c.Ref, eid, eid), http.StatusSeeOther)
}

var errAlreadySent = errors.New("the letter was already recorded as sent")

// recordLetterSent locks a draft as sent: its PDF is kept and it joins the
// case's conversation. due sets a reply follow-up. It returns the PDF's
// SHA-256.
func (a *App) recordLetterSent(ctx context.Context, c *Case, l *Letter, by int64, from string, now time.Time, ch, due string) (string, error) {
	data := a.renderLetter(ctx, c, l, now)
	sum := sha256.Sum256(data)
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE letters SET status='sent', pdf=$1, pdf_sha256=$2, sent_at=$3, sent_by=$4 WHERE id=$5 AND status='draft'`,
		data, hex.EncodeToString(sum[:]), now, nullID(by), l.ID)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", errAlreadySent
	}
	var dueArg, followup any
	if due != "" {
		dueArg = due
		var fid int64
		tx.QueryRow(`INSERT INTO followups (case_id, title, due_on, created_by) VALUES ($1,$2,$3,$4) RETURNING id`,
			c.ID, "Expect a reply to “"+clip(l.Subject, 120)+"”", due, nullID(by)).Scan(&fid)
		followup = fid
	}
	var thread any
	if l.ThreadID > 0 {
		thread = l.ThreadID
	}
	if _, err := tx.Exec(`INSERT INTO emails (case_id, thread_id, direction, channel, letter_id, subject, from_addr, to_addr, sent_at, body, reply_due, followup_id, created_by, subject_key)
		VALUES ($1,$2,'sent',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, c.ID, thread, ch, l.ID, l.Subject, from, l.Recipient, now, l.Body, dueArg, followup, nullID(by), investigate.NormalizeSubject(l.Subject)); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

func (a *App) letterDelete(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	res, _ := a.db().ExecContext(r.Context(), `DELETE FROM letters WHERE id=$1 AND case_id=$2 AND status='draft'`, formID(r.PathValue("id")), c.ID)
	if n, _ := res.RowsAffected(); n > 0 {
		a.event(r.Context(), c.ID, u.ID, "draft letter discarded", "")
		flash(w, "Draft discarded.")
	}
	http.Redirect(w, r, caseURL(c, "correspondence"), http.StatusSeeOther)
}

func (a *App) letterheadLogo(w http.ResponseWriter, r *http.Request, u *User) {
	lh := a.letterhead(r.Context(), formID(r.PathValue("id")))
	if !lh.HasLogo || lh.ID != formID(r.PathValue("id")) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", lh.LogoType)
	w.Header().Set("Cache-Control", "private, max-age=60")
	w.Write(lh.Logo)
}

func (a *App) adminLetterhead(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	list := a.letterheads(ctx, false)
	for i := range list {
		a.db().QueryRowContext(ctx, `SELECT count(*) FROM letters WHERE letterhead_id=$1`, list[i].ID).Scan(&list[i].Letters)
	}
	data := map[string]any{"Section": "admin", "Admin": "letterhead", "Letterheads": list}
	switch e := r.URL.Query().Get("edit"); {
	case e == "new":
		data["Edit"] = Letterhead{Active: true}
	case e != "":
		if lh := a.letterhead(ctx, formID(e)); lh.ID == formID(e) {
			data["Edit"] = lh
		}
	default:
		if len(list) > 0 {
			data["Edit"] = a.letterhead(ctx, list[0].ID)
		}
	}
	a.render(w, r, u, "admin_letterhead", "Letterheads", data)
}

const letterheadSnap = `SELECT name, org_name, address, contact, is_default, active, length(logo) AS logo_bytes FROM letterheads WHERE id=$1`

func (a *App) adminLetterheadSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	id := formID(r.FormValue("id"))
	name := clip(strings.TrimSpace(r.FormValue("name")), 120)
	org := clip(r.FormValue("org_name"), 200)
	if name == "" {
		name = org
	}
	if name == "" {
		flashErr(w, "Give the letterhead a name.")
		http.Redirect(w, r, "/admin/letterhead?edit=new", http.StatusSeeOther)
		return
	}
	var logo []byte
	var logoType string
	if r.MultipartForm != nil && len(r.MultipartForm.File["logo"]) > 0 {
		if f, _, err := r.FormFile("logo"); err == nil {
			defer f.Close()
			data, _ := io.ReadAll(io.LimitReader(f, 768<<10+1))
			cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
			bad := ""
			switch {
			case len(data) > 768<<10:
				bad = "Logos are limited to 768 KiB."
			case err != nil || (format != "png" && format != "jpeg"):
				bad = "The logo must be a PNG or JPEG image."
			case cfg.Width > 2048 || cfg.Height > 2048:
				bad = "The logo must be at most 2048×2048 pixels."
			}
			if bad != "" {
				flashErr(w, bad)
				http.Redirect(w, r, "/admin/letterhead?edit="+fmt.Sprint(id), http.StatusSeeOther)
				return
			}
			logo, logoType = data, "image/"+format
		}
	}
	active := r.FormValue("active") == "on"
	makeDefault := r.FormValue("is_default") == "on"
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	var before map[string]any
	if id > 0 {
		before = a.snapshotRow(ctx, letterheadSnap, id)
		if _, err := tx.ExecContext(ctx, `UPDATE letterheads SET name=$1, org_name=$2, address=$3, contact=$4, active=$5, updated_by=$6, updated_at=now() WHERE id=$7`,
			name, org, clip(r.FormValue("address"), 1000), clip(r.FormValue("contact"), 500), active, u.ID, id); err != nil {
			a.fail(w, err)
			return
		}
	} else if err := tx.QueryRowContext(ctx, `INSERT INTO letterheads (name, org_name, address, contact, active, updated_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		name, org, clip(r.FormValue("address"), 1000), clip(r.FormValue("contact"), 500), active, u.ID).Scan(&id); err != nil {
		a.fail(w, err)
		return
	}
	if r.FormValue("remove_logo") == "on" {
		tx.ExecContext(ctx, `UPDATE letterheads SET logo=NULL, logo_type='' WHERE id=$1`, id)
	}
	if logo != nil {
		tx.ExecContext(ctx, `UPDATE letterheads SET logo=$1, logo_type=$2 WHERE id=$3`, logo, logoType, id)
	}
	if makeDefault {
		tx.ExecContext(ctx, `UPDATE letterheads SET is_default=false WHERE is_default AND id<>$1`, id)
		tx.ExecContext(ctx, `UPDATE letterheads SET is_default=true, active=true WHERE id=$1`, id)
	}
	// There is always exactly one default, and it stays in use.
	tx.ExecContext(ctx, `UPDATE letterheads SET active=true WHERE is_default`)
	tx.ExecContext(ctx, `UPDATE letterheads SET is_default=true WHERE id=(SELECT id FROM letterheads ORDER BY active DESC, id LIMIT 1) AND NOT EXISTS (SELECT 1 FROM letterheads WHERE is_default)`)
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.configChange(ctx, u, "Letterhead", name, before, a.snapshotRow(ctx, letterheadSnap, id))
	a.event(ctx, 0, u.ID, "letterhead updated", name)
	flash(w, "Letterhead saved. Letters already sent keep the PDF they were sent with.")
	http.Redirect(w, r, fmt.Sprintf("/admin/letterhead?edit=%d", id), http.StatusSeeOther)
}

func (a *App) adminTemplates(w http.ResponseWriter, r *http.Request, u *User) {
	data := map[string]any{"Section": "admin", "Admin": "templates", "Templates": a.templates(r.Context(), false)}
	if id := formID(r.URL.Query().Get("edit")); id > 0 {
		for _, t := range data["Templates"].([]Template) {
			if t.ID == id {
				data["Edit"] = t
			}
		}
	} else if r.URL.Query().Get("edit") == "new" {
		data["Edit"] = Template{Active: true}
	}
	data["Letterheads"] = a.letterheads(r.Context(), true)
	a.render(w, r, u, "admin_templates", "Letter templates", data)
}

func (a *App) adminTemplateSave(w http.ResponseWriter, r *http.Request, u *User) {
	name, subject, body := clip(r.FormValue("name"), 120), clip(r.FormValue("subject"), 300), clip(r.FormValue("body"), 30000)
	active := r.FormValue("active") == "on"
	id := formID(r.FormValue("id"))
	if name == "" || subject == "" || body == "" {
		flashErr(w, "A template needs a name, subject and body.")
		http.Redirect(w, r, "/admin/templates", http.StatusSeeOther)
		return
	}
	var lh any
	if v := formID(r.FormValue("letterhead")); v > 0 {
		lh = v
	}
	before := a.snapshotRow(r.Context(), `SELECT name, subject, body, active, letterhead_id FROM letter_templates WHERE id=$1`, id)
	if id > 0 {
		a.db().ExecContext(r.Context(), `UPDATE letter_templates SET name=$1, subject=$2, body=$3, active=$4, updated_by=$5, letterhead_id=$7, updated_at=now() WHERE id=$6`, name, subject, body, active, u.ID, id, lh)
	} else {
		a.db().QueryRowContext(r.Context(), `INSERT INTO letter_templates (name, subject, body, active, updated_by, letterhead_id) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, name, subject, body, active, u.ID, lh).Scan(&id)
	}
	a.configChange(r.Context(), u, "Letter templates", name, before, a.snapshotRow(r.Context(), `SELECT name, subject, body, active, letterhead_id FROM letter_templates WHERE id=$1`, id))
	a.event(r.Context(), 0, u.ID, "template saved", name)
	flash(w, "Template saved. Existing letters are not changed.")
	http.Redirect(w, r, "/admin/templates", http.StatusSeeOther)
}
