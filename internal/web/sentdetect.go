package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/bronkra"
	"github.com/z354prance/watchpost/internal/investigate"
)

// Sent detection. Watchpost never sends: people copy a letter or reply into
// Outlook and send it from a shared mailbox (abuse@, compliance@ …). To save
// them recording it by hand, Watchpost looks for each recent draft in the
// Sent folders the drafter's key can read (their own and every shared
// mailbox's), by recipient, and compares the text. A close match records the
// letter as sent with the real time and attaches the sent copy; a looser one
// is offered for a person to confirm. Read-only throughout.

const (
	sentLookback   = 21 * 24 * time.Hour
	sentEvery      = 10 * time.Minute
	sentCallsLimit = 80
	sentSure       = 0.80 // share of the draft's wording found in the sent message
	sentMaybe      = 0.45
)

// sentFolders lists the Sent folders a key can read, cached for six hours.
func (a *App) sentFolders(ctx context.Context, userID int64, client *bronkra.Client) []bronkra.Folder {
	key := fmt.Sprintf("sentfolders:%d", userID)
	var out []bronkra.Folder
	if raw, ok := a.cache.Get(ctx, key); ok && json.Unmarshal([]byte(raw), &out) == nil {
		return out
	}
	folders, err := client.Folders(ctx)
	if err != nil {
		return nil
	}
	for _, f := range folders {
		if isSentFolder(f) {
			out = append(out, f)
		}
	}
	b, _ := json.Marshal(out)
	a.cache.Set(ctx, key, string(b), 6*time.Hour)
	return out
}

var sentNameRe = regexp.MustCompile(`(?i)^(sent|sent items|sent mail|sent messages|gesendete (objekte|elemente)|éléments envoyés|elementos enviados)$`)

func isSentFolder(f bronkra.Folder) bool {
	name := f.Name
	if name == "" {
		p := strings.Split(strings.Trim(f.Path, "/"), "/")
		name = p[len(p)-1]
	}
	return sentNameRe.MatchString(strings.TrimSpace(name))
}

// wording turns text into comparable four-word runs, ignoring quoted text,
// signatures' layout, case and punctuation.
var sentQuoteRe = regexp.MustCompile(`(?im)^\s*(on .{3,120} wrote:|-----\s*original message\s*-----|from:\s.+)$`)

func wording(text string) []string {
	if loc := sentQuoteRe.FindStringIndex(text); loc != nil {
		text = text[:loc[0]]
	}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), ">") {
			lines = append(lines, l)
		}
	}
	words := strings.Fields(nonAlnum.ReplaceAllString(strings.ToLower(strings.Join(lines, " ")), " "))
	if len(words) < 4 {
		return words
	}
	out := make([]string, 0, len(words)-3)
	for i := 0; i+4 <= len(words); i++ {
		out = append(out, strings.Join(words[i:i+4], " "))
	}
	return out
}

// similarity is the share of the draft's wording found in the sent text.
func similarity(draft, sent string) float64 {
	d, s := wording(draft), wording(sent)
	if len(d) == 0 || len(s) == 0 {
		return 0
	}
	have := map[string]bool{}
	for _, x := range s {
		have[x] = true
	}
	n := 0
	for _, x := range d {
		if have[x] {
			n++
		}
	}
	return float64(n) / float64(len(d))
}

type draftLetter struct {
	ID, CaseID, By     int64
	Recipient, Subject string
	Body               string
	Created            time.Time
}

// runDueSentChecks looks for recent drafts in Sent folders, each drafter's
// key at most every ten minutes.
func (a *App) runDueSentChecks(ctx context.Context) {
	db := a.db()
	if db == nil || !a.mailSettings(ctx).Enabled {
		return
	}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT l.created_by FROM letters l JOIN cases c ON c.id=l.case_id JOIN user_mail_keys k ON k.user_id=l.created_by
		WHERE l.status='draft' AND l.recipient LIKE '%@%' AND l.created_at > now() - make_interval(secs => $1)
		AND (k.sent_checked_at IS NULL OR k.sent_checked_at < now() - make_interval(secs => $2)) LIMIT 5`, sentLookback.Seconds(), sentEvery.Seconds()-15)
	if err != nil {
		return
	}
	var users []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		users = append(users, id)
	}
	rows.Close()
	for _, id := range users {
		res, _ := db.ExecContext(ctx, `UPDATE user_mail_keys SET sent_checked_at=now() WHERE user_id=$1
			AND (sent_checked_at IS NULL OR sent_checked_at < now() - make_interval(secs => $2))`, id, sentEvery.Seconds()-15)
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		a.bg.Add(1)
		go func(id int64) {
			defer a.bg.Done()
			c, cancel := context.WithTimeout(a.bgCtx, 4*time.Minute)
			defer cancel()
			if err := a.checkSent(c, id); err != nil && c.Err() == nil {
				a.log.Printf("sent detection for user %d: %v", id, err)
			}
		}(id)
	}
}

func (a *App) checkSent(ctx context.Context, userID int64) error {
	client, account, err := a.mailClient(ctx, userID)
	if err != nil {
		return err
	}
	rows, err := a.db().QueryContext(ctx, `SELECT l.id, l.case_id, l.created_by, l.recipient, l.subject, l.body, l.created_at
		FROM letters l JOIN cases c ON c.id=l.case_id
		WHERE l.created_by=$1 AND l.status='draft' AND l.recipient LIKE '%@%' AND l.created_at > now() - make_interval(secs => $2)
		ORDER BY l.created_at DESC LIMIT 20`, userID, sentLookback.Seconds())
	if err != nil {
		return err
	}
	var drafts []draftLetter
	for rows.Next() {
		var d draftLetter
		if rows.Scan(&d.ID, &d.CaseID, &d.By, &d.Recipient, &d.Subject, &d.Body, &d.Created) == nil {
			drafts = append(drafts, d)
		}
	}
	rows.Close()
	if len(drafts) == 0 {
		return nil
	}
	folders := a.sentFolders(ctx, userID, client)
	calls := 1
	for _, d := range drafts {
		to := senderAddr(d.Recipient)
		if to == "" {
			continue
		}
		after := d.Created.In(a.tz).AddDate(0, 0, -1).Format("01/02/2006")
		query := `to:"` + to + `" after:` + after
		var found []bronkra.Found
		// The person's own Sent folder, then every shared mailbox's.
		if calls < sentCallsLimit {
			calls++
			if f, err := client.Search(ctx, "in:sent "+query, 5); err == nil {
				found = append(found, f...)
			}
		}
		for _, sf := range folders {
			if calls >= sentCallsLimit {
				break
			}
			calls++
			if f, _, err := client.InFolder(ctx, sf.ID, query, false, 0, 5); err == nil {
				found = append(found, f...)
			}
		}
		seen := map[string]bool{}
		for _, f := range found {
			if seen[f.ID] || calls >= sentCallsLimit {
				continue
			}
			seen[f.ID] = true
			key := "bronkra:" + strings.ToLower(fallback(f.Mailbox, account)) + ":" + f.ID
			var known int
			a.db().QueryRowContext(ctx, `SELECT count(*) FROM letter_sent_matches WHERE letter_id=$1 AND remote_key=$2`, d.ID, key).Scan(&known)
			if known > 0 {
				continue
			}
			calls++
			src, _, err := client.Original(ctx, f.ID)
			if err != nil {
				continue
			}
			an := investigate.AnalyzeEmail([]byte(src))
			if an.SentAt != nil && an.SentAt.Before(d.Created.Add(-time.Hour)) {
				continue // sent before the draft existed
			}
			if !addressesOverlap(an.To+","+an.Cc, d.Recipient) {
				continue
			}
			score := similarity(d.Body, an.BodyText)
			status := ""
			switch {
			case score >= sentSure:
				status = "confirmed"
			case score >= sentMaybe:
				status = "pending"
			default:
				continue
			}
			var sentAt any
			if an.SentAt != nil {
				sentAt = *an.SentAt
			}
			var mid int64
			if a.db().QueryRowContext(ctx, `INSERT INTO letter_sent_matches (letter_id, remote_key, score, sent_at, from_addr, to_addr, subject, raw, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (letter_id, remote_key) DO NOTHING RETURNING id`,
				d.ID, key, score, sentAt, clip(an.From, 500), clip(an.To, 1000), clip(an.Subject, 300), []byte(src), status).Scan(&mid) != nil {
				continue
			}
			if status == "confirmed" {
				if err := a.applySentMatch(ctx, mid, 0); err != nil {
					a.log.Printf("sent detection: letter %d: %v", d.ID, err)
				}
				break
			}
		}
	}
	return nil
}

// SentMatch is a message in a Sent folder that may be a draft letter.
type SentMatch struct {
	ID       int64
	Score    float64
	SentAt   *time.Time
	From, To string
	Subject  string
}

func (m SentMatch) Percent() int { return int(m.Score*100 + 0.5) }

func (a *App) pendingSentMatches(ctx context.Context, letterID int64) []SentMatch {
	rows, err := a.db().QueryContext(ctx, `SELECT id, score, sent_at, from_addr, to_addr, subject FROM letter_sent_matches
		WHERE letter_id=$1 AND status='pending' ORDER BY score DESC LIMIT 5`, letterID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []SentMatch
	for rows.Next() {
		var m SentMatch
		if rows.Scan(&m.ID, &m.Score, &m.SentAt, &m.From, &m.To, &m.Subject) == nil {
			out = append(out, m)
		}
	}
	return out
}

// applySentMatch records the letter as sent from a Sent Items message: the
// letter takes the text actually sent, is locked with the real sent time,
// and the sent copy joins the case's conversation. by is who confirmed it
// (0 when Watchpost was sure on its own).
func (a *App) applySentMatch(ctx context.Context, matchID, by int64) error {
	var letterID int64
	var raw []byte
	var key string
	if err := a.db().QueryRowContext(ctx, `SELECT letter_id, raw, remote_key FROM letter_sent_matches WHERE id=$1`, matchID).Scan(&letterID, &raw, &key); err != nil {
		return err
	}
	var caseID, drafter int64
	if err := a.db().QueryRowContext(ctx, `SELECT case_id, COALESCE(created_by,0) FROM letters WHERE id=$1`, letterID).Scan(&caseID, &drafter); err != nil {
		return err
	}
	c, err := a.caseByID(ctx, caseID)
	if err != nil {
		return err
	}
	var l *Letter
	for _, x := range a.letters(ctx, caseID) {
		if x.ID == letterID {
			x := x
			l = &x
		}
	}
	if l == nil || l.Status != "draft" {
		return errAlreadySent
	}
	an := investigate.AnalyzeEmail(raw)
	if body := strings.TrimSpace(an.BodyText); body != "" {
		// Keep what was actually sent.
		l.Body = clip(body, 30000)
		l.Subject = clip(fallback(an.Subject, l.Subject), 300)
		a.db().ExecContext(ctx, `UPDATE letters SET body=$2, subject=$3, updated_at=now() WHERE id=$1 AND status='draft'`, l.ID, l.Body, l.Subject)
	}
	sentAt := time.Now()
	if an.SentAt != nil {
		sentAt = *an.SentAt
	}
	who := by
	if who == 0 {
		who = drafter
	}
	sum, err := a.recordLetterSent(ctx, c, l, who, an.From, sentAt, "email", "")
	if err != nil {
		return err
	}
	a.db().ExecContext(ctx, `UPDATE letter_sent_matches SET status='confirmed', confirmed_by=$2 WHERE id=$1`, matchID, nullID(by))
	a.db().ExecContext(ctx, `UPDATE letter_sent_matches SET status='rejected' WHERE letter_id=$1 AND status='pending'`, letterID)
	// The Sent Items copy attaches to the letter's entry in the conversation.
	if _, skip, err := a.saveConversationEmail(ctx, incoming{CaseID: caseID, Name: cleanName(clip(an.Subject, 80)) + ".eml", Data: raw, Dir: "sent", RemoteKey: key}); err != nil || skip != "" {
		a.log.Printf("sent detection: saving sent copy for letter %d: %v %s", l.ID, err, skip)
	}
	how := "found in Sent Items"
	if by > 0 {
		how = "found in Sent Items and confirmed"
	}
	a.event(ctx, caseID, by, "letter sent", fmt.Sprintf("%s, sent %s from %s to %s: %s (PDF SHA-256 %s)", how,
		sentAt.In(a.tz).Format("Jan 2, 2006 3:04 PM"), fallback(an.From, "?"), fallback(an.To, l.Recipient), l.Subject, sum))
	return nil
}

func (a *App) caseByID(ctx context.Context, id int64) (*Case, error) {
	cs, err := a.queryCases(ctx, ` WHERE c.id=$1`, id)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, errNotFound
	}
	return cs[0], nil
}

// letterSentMatch confirms or rejects a possible Sent Items match.
func (a *App) letterSentMatch(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	l := a.letterFor(w, r, c)
	if l == nil {
		return
	}
	ctx := r.Context()
	dest := fmt.Sprintf("/cases/%s/letters/%d", c.Ref, l.ID)
	mid := formID(r.FormValue("match"))
	var owner int64
	if a.db().QueryRowContext(ctx, `SELECT letter_id FROM letter_sent_matches WHERE id=$1 AND status='pending'`, mid).Scan(&owner) != nil || owner != l.ID {
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	switch r.FormValue("action") {
	case "confirm":
		if err := a.applySentMatch(ctx, mid, u.ID); err != nil {
			flashErr(w, "Couldn't record it: "+err.Error()+".")
		} else {
			flash(w, "Recorded as sent, with the text and time from Sent Items.")
		}
	case "reject":
		a.db().ExecContext(ctx, `UPDATE letter_sent_matches SET status='rejected', confirmed_by=$2 WHERE id=$1`, mid, u.ID)
		flash(w, "Noted; that message won't be offered again.")
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}
