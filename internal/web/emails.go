package web

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Email is one message in a case's correspondence: something the team sent
// (a letter recorded as sent, or an uploaded copy from Sent Items) or a reply
// received (an uploaded .eml).
type Email struct {
	ID          int64
	ThreadID    int64
	Direction   string
	Channel     string
	FileID      int64
	LetterID    int64
	Subject     string
	From        string
	To          string
	Cc          string
	SentAt      time.Time
	MessageID   string
	InReplyTo   string
	Refs        string
	Body        string
	Attachments []investigate.EmailAttachment
	ReplyDue    string
	FollowupID  int64
	By          string
	CreatedAt   time.Time
}

func (e Email) Sent() bool { return e.Direction == "sent" }

// Sender is the display name of whoever sent the message.
func (e Email) Sender() string {
	if a, err := mail.ParseAddress(e.From); err == nil {
		if a.Name != "" {
			return a.Name
		}
		return a.Address
	}
	if e.From == "" {
		return "Unknown sender"
	}
	return e.From
}

var quoteStartRe = regexp.MustCompile(`(?m)^(On .{6,200}wrote:\s*$|-{2,}\s*Original Message\s*-{2,}|From: .+\n(Sent|Date): .+)`)

// Fresh is the new part of the message; Quoted is the earlier conversation
// that mail clients include below a reply.
func (e Email) Fresh() string  { f, _ := splitQuoted(e.Body); return f }
func (e Email) Quoted() string { _, q := splitQuoted(e.Body); return q }

func (e Email) Snippet() string {
	f := strings.Join(strings.Fields(e.Fresh()), " ")
	r := []rune(f)
	if len(r) > 160 {
		return string(r[:160]) + "…"
	}
	return f
}

func splitQuoted(body string) (string, string) {
	if loc := quoteStartRe.FindStringIndex(body); loc != nil && loc[0] > 0 {
		return strings.TrimRight(body[:loc[0]], "\n "), body[loc[0]:]
	}
	// Trailing block of "> " lines.
	lines := strings.Split(body, "\n")
	i := len(lines)
	for i > 0 && (strings.HasPrefix(lines[i-1], ">") || strings.TrimSpace(lines[i-1]) == "") {
		i--
	}
	if i > 0 && i < len(lines)-1 {
		return strings.Join(lines[:i], "\n"), strings.Join(lines[i:], "\n")
	}
	return body, ""
}

type Thread struct {
	ID        int64
	Subject   string
	Messages  []Email
	Last      Email
	Awaiting  bool
	ReplyDue  string
	Received  int
	SentCount int
	People    []Email
}

const emailCols = `e.id, COALESCE(e.thread_id, e.id), e.direction, e.channel, COALESCE(e.file_id,0), COALESCE(e.letter_id,0), e.subject, e.from_addr,
	e.to_addr, e.cc_addr, e.sent_at, e.message_id, e.in_reply_to, e.refs, e.body, e.attachments, COALESCE(e.reply_due::text,''),
	COALESCE(e.followup_id,0), ` + "COALESCE(NULLIF(u.name,''), u.email, 'former user')" + `, e.created_at`

func (a *App) caseEmails(ctx context.Context, caseID int64) []Email {
	rows, err := a.db().QueryContext(ctx, `SELECT `+emailCols+` FROM emails e LEFT JOIN users u ON u.id=e.created_by
		WHERE e.case_id=$1 ORDER BY e.sent_at, e.id`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Email
	for rows.Next() {
		var e Email
		var att []byte
		if err := rows.Scan(&e.ID, &e.ThreadID, &e.Direction, &e.Channel, &e.FileID, &e.LetterID, &e.Subject, &e.From, &e.To, &e.Cc,
			&e.SentAt, &e.MessageID, &e.InReplyTo, &e.Refs, &e.Body, &att, &e.ReplyDue, &e.FollowupID, &e.By, &e.CreatedAt); err != nil {
			a.log.Print(err)
			continue
		}
		json.Unmarshal(att, &e.Attachments)
		out = append(out, e)
	}
	return out
}

func threads(emails []Email) []Thread {
	byID := map[int64]*Thread{}
	var order []int64
	for _, e := range emails {
		t, ok := byID[e.ThreadID]
		if !ok {
			t = &Thread{ID: e.ThreadID, Subject: e.Subject}
			byID[e.ThreadID] = t
			order = append(order, e.ThreadID)
		}
		t.Messages = append(t.Messages, e)
		t.Last = e
		seen := false
		for _, p := range t.People {
			if strings.EqualFold(p.From, e.From) {
				seen = true
			}
		}
		if e.From != "" && !seen {
			t.People = append(t.People, e)
		}
		if e.Sent() {
			t.SentCount++
			if e.ReplyDue != "" {
				t.ReplyDue = e.ReplyDue
				t.Awaiting = true
			}
		} else {
			t.Received++
			t.Awaiting = false
		}
	}
	out := make([]Thread, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last.SentAt.After(out[j].Last.SentAt) })
	return out
}

var subjectPrefixRe = regexp.MustCompile(`(?i)^\s*((re|fw|fwd|aw|sv|wg)\s*(\[\d+\])?\s*:\s*)+`)

func normSubject(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(subjectPrefixRe.ReplaceAllString(s, "")), " "))
}

// findThread links an incoming message to an existing conversation: first by
// In-Reply-To / References, then by subject.
func (a *App) findThread(ctx context.Context, caseID int64, ids []string, subject string) int64 {
	for _, id := range ids {
		var t int64
		if a.db().QueryRowContext(ctx, `SELECT COALESCE(thread_id, id) FROM emails WHERE case_id=$1 AND message_id=$2`, caseID, id).Scan(&t) == nil {
			return t
		}
	}
	if ns := normSubject(subject); ns != "" {
		rows, err := a.db().QueryContext(ctx, `SELECT COALESCE(thread_id, id), subject FROM emails WHERE case_id=$1 ORDER BY sent_at DESC`, caseID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var t int64
				var s string
				rows.Scan(&t, &s)
				if normSubject(s) == ns {
					return t
				}
			}
		}
	}
	return 0
}

func emailDomain(addr string) string {
	if a, err := mail.ParseAddress(addr); err == nil {
		addr = a.Address
	}
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return strings.ToLower(strings.Trim(addr[i+1:], "<> "))
	}
	return ""
}

// emailUpload stores one or more .eml files as correspondence. Each lands in
// the right conversation automatically; a reply posted from a thread's own
// "Add reply" box joins that thread.
func (a *App) emailUpload(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	forThread := formID(r.FormValue("thread"))
	dest := caseURL(c, "correspondence")
	if forThread > 0 {
		dest = fmt.Sprintf("/cases/%s/emails/%d", c.Ref, forThread)
	}
	if r.MultipartForm == nil || len(r.MultipartForm.File["files"]) == 0 {
		flashErr(w, "Choose one or more .eml files to upload.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	direction := r.FormValue("direction") // auto, sent, received
	var added, skipped []string
	var lastID int64
	if len(r.MultipartForm.File["files"]) > 20 {
		flashErr(w, "Upload at most 20 messages at a time.")
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	for _, fh := range r.MultipartForm.File["files"] {
		f, err := fh.Open()
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(f, maxEvidence+1))
		f.Close()
		name := cleanName(fh.Filename)
		if len(data) == 0 || len(data) > maxEvidence {
			skipped = append(skipped, name+" (empty or over 50 MiB)")
			continue
		}
		if strings.HasSuffix(strings.ToLower(name), ".msg") {
			skipped = append(skipped, name+" (Outlook .msg isn't supported yet; save or drag the message as .eml)")
			continue
		}
		an := investigate.AnalyzeEmail(data)
		if an.From == "" && an.Subject == "" {
			skipped = append(skipped, name+" (not an email message)")
			continue
		}
		dir := direction
		if dir != "sent" && dir != "received" {
			dir = "received"
			if emailDomain(an.From) != "" && emailDomain(an.From) == emailDomain(u.Email) {
				dir = "sent"
			}
		}
		msgID := strings.TrimSpace(an.MessageID)
		if msgID != "" {
			var exists bool
			a.db().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM emails WHERE case_id=$1 AND message_id=$2)`, c.ID, msgID).Scan(&exists)
			if exists {
				skipped = append(skipped, name+" (already in this case)")
				continue
			}
		}
		thread := a.findThread(ctx, c.ID, an.References, an.Subject)
		if thread == 0 && forThread > 0 {
			thread = forThread
		}
		sentAt := time.Now()
		if an.SentAt != nil {
			sentAt = *an.SentAt
		}
		sum := sha256.Sum256(data)
		att, _ := json.Marshal(an.Attachments)
		if an.Attachments == nil {
			att = []byte("[]")
		}
		var threadArg any
		if thread > 0 {
			threadArg = thread
		}
		tx, err := a.db().BeginTx(ctx, nil)
		if err != nil {
			a.fail(w, err)
			return
		}
		var fileID, id int64
		err = tx.QueryRow(`INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by)
			VALUES ($1,'correspondence',$2,'message/rfc822',$3,$4,$5,$6,$7) RETURNING id`,
			c.ID, name, len(data), hex.EncodeToString(sum[:]), clip(map[string]string{"sent": "Sent: ", "received": "Received: "}[dir]+an.Subject, 300), data, u.ID).Scan(&fileID)
		matched := false
		if err == nil && dir == "sent" {
			// The Sent Items copy of a letter already recorded as sent: attach
			// the original to that entry instead of adding a duplicate.
			var lid int64
			if tx.QueryRow(`SELECT e.id FROM emails e WHERE e.case_id=$1 AND e.direction='sent' AND e.letter_id IS NOT NULL AND e.file_id IS NULL
				AND lower(regexp_replace(e.subject, '\s+', ' ', 'g')) = lower(regexp_replace($2, '\s+', ' ', 'g'))
				ORDER BY e.sent_at DESC LIMIT 1`, c.ID, strings.TrimSpace(an.Subject)).Scan(&lid) == nil {
				_, err = tx.Exec(`UPDATE emails SET file_id=$1, message_id=$2, from_addr=$3, to_addr=$4, cc_addr=$5, sent_at=$6, attachments=$7 WHERE id=$8`,
					fileID, clip(msgID, 500), clip(an.From, 500), clip(an.To, 2000), clip(an.Cc, 2000), sentAt, att, lid)
				id, matched = lid, true
			}
		}
		if err == nil && !matched {
			err = tx.QueryRow(`INSERT INTO emails (case_id, thread_id, direction, file_id, subject, from_addr, to_addr, cc_addr, sent_at, message_id,
				in_reply_to, refs, body, attachments, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id`,
				c.ID, threadArg, dir, fileID, clip(an.Subject, 500), clip(an.From, 500), clip(an.To, 2000), clip(an.Cc, 2000), sentAt, clip(msgID, 500),
				clip(an.InReplyTo, 500), clip(strings.Join(an.References, " "), 5000), an.BodyText, att, u.ID).Scan(&id)
		}
		if err != nil {
			tx.Rollback()
			a.log.Printf("email upload: %v", err)
			skipped = append(skipped, name+" (could not be saved)")
			continue
		}
		if dir == "received" && thread > 0 {
			// A reply arrived: complete any "expect a reply" follow-up on the thread.
			tx.Exec(`UPDATE followups SET done_at=now(), done_by=$1 WHERE done_at IS NULL AND id IN
				(SELECT followup_id FROM emails WHERE COALESCE(thread_id,id)=$2 AND followup_id IS NOT NULL)`, u.ID, thread)
		}
		if err := tx.Commit(); err != nil {
			a.fail(w, err)
			return
		}
		lastID = id
		verb := map[string]string{"sent": "sent email saved", "received": "reply received"}[dir]
		a.event(ctx, c.ID, u.ID, verb, fmt.Sprintf("%s · %s", Email{From: an.From}.Sender(), clip(an.Subject, 120)))
		added = append(added, clip(an.Subject, 80))
	}
	msg := ""
	if len(added) == 1 {
		msg = "Saved “" + added[0] + "”."
	} else if len(added) > 1 {
		msg = fmt.Sprintf("Saved %d messages.", len(added))
	}
	if len(skipped) > 0 {
		msg += " Skipped: " + strings.Join(skipped, "; ") + "."
		flashErr(w, strings.TrimSpace(msg))
	} else {
		flash(w, msg)
	}
	if lastID > 0 && len(added) == 1 {
		dest = fmt.Sprintf("/cases/%s/emails/%d#m%d", c.Ref, lastID, lastID)
	} else if forThread > 0 {
		dest = fmt.Sprintf("/cases/%s/emails/%d", c.Ref, forThread)
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// emailView shows a whole conversation, newest message open, with the reply
// box at the bottom.
func (a *App) emailView(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	id := formID(r.PathValue("id"))
	all := a.caseEmails(r.Context(), c.ID)
	var threadID int64
	for _, e := range all {
		if e.ID == id {
			threadID = e.ThreadID
		}
	}
	if threadID == 0 {
		a.fail(w, errNotFound)
		return
	}
	var t Thread
	var others []Thread
	for _, th := range threads(all) {
		if th.ID == threadID {
			t = th
		} else {
			others = append(others, th)
		}
	}
	a.render(w, r, u, "thread", t.Subject+" · "+c.Ref, map[string]any{"Section": "cases", "Case": c, "Thread": t, "Focus": id,
		"Others": others, "Channels": channels})
}

func (a *App) emailOriginal(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var name string
	var data []byte
	err := a.db().QueryRowContext(r.Context(), `SELECT f.name, f.data FROM emails e JOIN files f ON f.id=e.file_id
		WHERE e.id=$1 AND e.case_id=$2`, formID(r.PathValue("id")), c.ID).Scan(&name, &data)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	if !strings.HasSuffix(strings.ToLower(name), ".eml") {
		name += ".eml"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Write(data)
}

func (a *App) emailAttachment(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var data []byte
	err := a.db().QueryRowContext(r.Context(), `SELECT f.data FROM emails e JOIN files f ON f.id=e.file_id
		WHERE e.id=$1 AND e.case_id=$2`, formID(r.PathValue("id")), c.ID).Scan(&data)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	att, body, ok := investigate.ExtractAttachment(data, int(formID(r.PathValue("n"))))
	if !ok {
		a.fail(w, errNotFound)
		return
	}
	name := att.Name
	if name == "" {
		name = "attachment"
	}
	a.event(r.Context(), c.ID, u.ID, "downloaded email attachment", name+" (SHA-256 "+att.SHA256+")")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": cleanName(name)}))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Write(body)
}

// emailMove puts a message into another conversation (or its own) when the
// automatic match was wrong.
func (a *App) emailMove(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	id := formID(r.PathValue("id"))
	target := formID(r.FormValue("thread"))
	ctx := r.Context()
	var cur int64
	if err := a.db().QueryRowContext(ctx, `SELECT COALESCE(thread_id,id) FROM emails WHERE id=$1 AND case_id=$2`, id, c.ID).Scan(&cur); err != nil {
		a.fail(w, errNotFound)
		return
	}
	if target == 0 || target == id {
		// Make it the start of its own conversation; anything that hung off it follows.
		a.db().ExecContext(ctx, `UPDATE emails SET thread_id=NULL WHERE id=$1`, id)
		if cur == id {
			http.Redirect(w, r, fmt.Sprintf("/cases/%s/emails/%d", c.Ref, id), http.StatusSeeOther)
			return
		}
		target = id
	} else {
		var ok bool
		a.db().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM emails WHERE id=$1 AND case_id=$2 AND thread_id IS NULL)`, target, c.ID).Scan(&ok)
		if !ok {
			a.fail(w, errNotFound)
			return
		}
		a.db().ExecContext(ctx, `UPDATE emails SET thread_id=$1 WHERE id=$2 OR thread_id=$2`, target, id)
		a.db().ExecContext(ctx, `UPDATE emails SET thread_id=NULL WHERE id=$1`, target)
	}
	a.event(ctx, c.ID, u.ID, "email moved", fmt.Sprintf("message #%d to conversation #%d", id, target))
	flash(w, "Message moved.")
	http.Redirect(w, r, fmt.Sprintf("/cases/%s/emails/%d#m%d", c.Ref, id, id), http.StatusSeeOther)
}

// emailReplyDue sets or clears "reply expected by" on a sent message.
func (a *App) emailReplyDue(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	id := formID(r.PathValue("id"))
	ctx := r.Context()
	var subject string
	var fid sql.NullInt64
	if err := a.db().QueryRowContext(ctx, `SELECT subject, followup_id FROM emails WHERE id=$1 AND case_id=$2 AND direction='sent'`, id, c.ID).Scan(&subject, &fid); err != nil {
		a.fail(w, errNotFound)
		return
	}
	due := r.FormValue("reply_due")
	if fid.Valid {
		a.db().ExecContext(ctx, `DELETE FROM followups WHERE id=$1 AND done_at IS NULL`, fid.Int64)
	}
	if _, err := time.Parse("2006-01-02", due); err == nil {
		var newID int64
		a.db().QueryRowContext(ctx, `INSERT INTO followups (case_id, title, due_on, created_by) VALUES ($1,$2,$3,$4) RETURNING id`,
			c.ID, "Expect a reply to “"+clip(subject, 120)+"”", due, u.ID).Scan(&newID)
		a.db().ExecContext(ctx, `UPDATE emails SET reply_due=$1, followup_id=$2 WHERE id=$3`, due, newID, id)
		a.event(ctx, c.ID, u.ID, "reply expected", subject+" by "+due)
		flash(w, "You'll be reminded on "+due+" if no reply has been added.")
	} else {
		a.db().ExecContext(ctx, `UPDATE emails SET reply_due=NULL, followup_id=NULL WHERE id=$1`, id)
		flash(w, "Reply reminder removed.")
	}
	http.Redirect(w, r, fmt.Sprintf("/cases/%s/emails/%d#m%d", c.Ref, id, id), http.StatusSeeOther)
}

var _ = errors.New

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}
