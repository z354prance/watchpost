package web

import (
	"context"
	"net/mail"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/bronkra"
	"github.com/z354prance/watchpost/internal/investigate"
)

// Replies to letters sent from an investigator's own mail, found through
// Bronkra with their key. Watchpost never sends, so it first finds the sent
// message in the Sent folder to learn its Message-ID, then records only
// messages whose In-Reply-To or References name it. Nothing in the mailbox
// is changed.

const (
	replyLookback     = 30 * 24 * time.Hour
	replyEmailsPerRun = 25
	replyCallsPerRun  = 60
	replyEvery        = 5 * time.Minute
)

var subjectCleaner = strings.NewReplacer(`"`, " ", `\`, " ", "(", " ", ")", " ")

func searchSubject(s string) string {
	return strings.Join(strings.Fields(subjectCleaner.Replace(normSubject(s))), " ")
}

// runDueReplyChecks checks, for each person with a key and recent sent
// letters, at most every five minutes.
func (a *App) runDueReplyChecks(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	s := a.mailSettings(ctx)
	if !s.Enabled || !s.Replies {
		return
	}
	rows, err := db.QueryContext(ctx, `SELECT k.user_id FROM user_mail_keys k JOIN users u ON u.id=k.user_id
		WHERE u.active AND (k.replies_checked_at IS NULL OR k.replies_checked_at < now() - make_interval(secs => $1))
		AND EXISTS (SELECT 1 FROM emails e JOIN cases c ON c.id=e.case_id WHERE e.created_by=k.user_id AND e.direction='sent' AND e.channel='email'
			AND e.sent_at > now() - make_interval(secs => $2))
		ORDER BY k.replies_checked_at NULLS FIRST LIMIT 5`, replyEvery.Seconds()-15, replyLookback.Seconds())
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
		// Mark first so another replica doesn't start the same check.
		res, _ := db.ExecContext(ctx, `UPDATE user_mail_keys SET replies_checked_at=now() WHERE user_id=$1
			AND (replies_checked_at IS NULL OR replies_checked_at < now() - make_interval(secs => $2))`, id, replyEvery.Seconds()-15)
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		a.bg.Add(1)
		go func(id int64) {
			defer a.bg.Done()
			c, cancel := context.WithTimeout(a.bgCtx, 4*time.Minute)
			defer cancel()
			if _, err := a.checkReplies(c, id); err != nil && c.Err() == nil {
				a.log.Printf("bronkra replies for user %d: %v", id, err)
			}
		}(id)
	}
}

type sentEmail struct {
	ID, CaseID, Thread     int64
	Subject, To, MessageID string
	RemoteKey              string
	SentAt                 time.Time
}

// checkReplies looks for replies to one person's recent sent letters.
func (a *App) checkReplies(ctx context.Context, userID int64) (int, error) {
	client, account, err := a.mailClient(ctx, userID)
	if err != nil {
		return 0, err
	}
	db := a.db()
	rows, err := db.QueryContext(ctx, `SELECT e.id, e.case_id, COALESCE(e.thread_id, e.id), e.subject, e.to_addr, e.message_id, e.remote_key, e.sent_at
		FROM emails e JOIN cases c ON c.id=e.case_id WHERE e.created_by=$1 AND e.direction='sent' AND e.channel='email'
		AND e.sent_at > now() - make_interval(secs => $2) ORDER BY e.sent_at DESC LIMIT $3`, userID, replyLookback.Seconds(), replyEmailsPerRun)
	if err != nil {
		return 0, err
	}
	var sent []sentEmail
	for rows.Next() {
		var e sentEmail
		if rows.Scan(&e.ID, &e.CaseID, &e.Thread, &e.Subject, &e.To, &e.MessageID, &e.RemoteKey, &e.SentAt) == nil {
			sent = append(sent, e)
		}
	}
	rows.Close()
	calls, recorded := 0, 0
	var problem error
	keyFor := func(f bronkra.Found) string {
		return "bronkra:" + strings.ToLower(fallback(f.Mailbox, account)) + ":" + f.ID
	}
	// 1. Learn the Message-ID of sent letters from the Sent folder.
	for i := range sent {
		e := &sent[i]
		if e.MessageID != "" || calls >= replyCallsPerRun {
			continue
		}
		subject := searchSubject(e.Subject)
		if subject == "" {
			continue
		}
		calls++
		found, err := client.Search(ctx, `in:sent subject:"`+subject+`" after:`+e.SentAt.In(a.tz).AddDate(0, 0, -2).Format("01/02/2006"), 5)
		if err != nil {
			problem = err
			break
		}
		for _, f := range found {
			if calls >= replyCallsPerRun {
				break
			}
			calls++
			src, _, err := client.Original(ctx, f.ID)
			if err != nil {
				problem = err
				break
			}
			an := investigate.AnalyzeEmail([]byte(src))
			if an.MessageID == "" || !sameSubject(an.Subject, e.Subject) || !addressesOverlap(an.To+","+an.Cc, e.To) {
				continue
			}
			e.MessageID, e.RemoteKey = strings.TrimSpace(an.MessageID), keyFor(f)
			db.ExecContext(ctx, `UPDATE emails SET message_id=$1, remote_key=$2, from_addr=CASE WHEN from_addr='' THEN $3 ELSE from_addr END,
				source_note='Message-ID found in the Bronkra Sent folder.' WHERE id=$4 AND message_id=''`, clip(e.MessageID, 500), clip(e.RemoteKey, 600), clip(an.From, 500), e.ID)
			break
		}
		if problem != nil {
			break
		}
	}
	// 2. Find replies by subject and keep only those that refer to a sent letter.
	searched := map[string]bool{}
	for _, e := range sent {
		if problem != nil || calls >= replyCallsPerRun {
			break
		}
		subject := searchSubject(e.Subject)
		if e.MessageID == "" || subject == "" || searched[subject] {
			continue
		}
		searched[subject] = true
		calls++
		found, err := client.Search(ctx, `subject:"`+subject+`" -in:sent after:`+e.SentAt.In(a.tz).AddDate(0, 0, -1).Format("01/02/2006"), 20)
		if err != nil {
			problem = err
			break
		}
		for _, f := range found {
			rk := keyFor(f)
			if rk == e.RemoteKey || calls >= replyCallsPerRun {
				continue
			}
			var known bool
			db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bronkra_seen WHERE user_id=$1 AND remote_key=$2) OR EXISTS(SELECT 1 FROM emails WHERE remote_key=$2)`, userID, rk).Scan(&known)
			if known {
				continue
			}
			calls++
			src, truncated, err := client.Original(ctx, f.ID)
			if err != nil {
				problem = err
				break
			}
			ok, err := a.recordReply(ctx, client, sent, rk, f.ID, []byte(src), truncated, &calls)
			if err != nil {
				return recorded, err
			}
			if ok {
				recorded++
			} else {
				db.ExecContext(ctx, `INSERT INTO bronkra_seen (user_id, remote_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, userID, rk)
			}
		}
	}
	note := ""
	if problem != nil {
		note = problem.Error()
	} else if calls >= replyCallsPerRun {
		note = "Stopped after this check's Bronkra call budget; the rest is checked next time."
	}
	save := context.WithoutCancel(ctx)
	db.ExecContext(save, `UPDATE user_mail_keys SET replies_checked_at=now(), replies_note=$2 WHERE user_id=$1`, userID, clip(note, 500))
	db.ExecContext(save, `DELETE FROM bronkra_seen WHERE seen_at < now() - interval '45 days'`)
	return recorded, problem
}

// recordReply adds a message to the case of the sent letter it answers, if
// its In-Reply-To or References name one.
func (a *App) recordReply(ctx context.Context, client *bronkra.Client, sent []sentEmail, remoteKey, id string, raw []byte, truncated bool, calls *int) (bool, error) {
	an := investigate.AnalyzeEmail(raw)
	refs := map[string]bool{}
	for _, x := range append([]string{an.InReplyTo}, an.References...) {
		if x = strings.TrimSpace(x); x != "" {
			refs[x] = true
		}
	}
	for _, e := range sent {
		if e.MessageID == "" || !refs[e.MessageID] {
			continue
		}
		in := incoming{CaseID: e.CaseID, Name: cleanName(clip(fallback(an.Subject, "reply"), 80)) + ".eml", Data: raw, Dir: "received", Thread: e.Thread, RemoteKey: remoteKey}
		if truncated {
			in.SourceNote = shortenedNote
			if *calls < replyCallsPerRun {
				*calls++
				if m, err := client.GetMessage(ctx, id); err == nil {
					in.Text = m.Text
				}
			}
		}
		_, skip, err := a.saveConversationEmail(ctx, in)
		if err != nil {
			return false, err
		}
		return skip == "", nil
	}
	return false, nil
}

func sameSubject(a, b string) bool {
	return strings.EqualFold(strings.Join(strings.Fields(normSubject(a)), " "), strings.Join(strings.Fields(normSubject(b)), " "))
}

// addressesOverlap reports whether any address in list a is in list b.
func addressesOverlap(a, b string) bool {
	set := map[string]bool{}
	for _, x := range parseAddrs(b) {
		set[x] = true
	}
	for _, x := range parseAddrs(a) {
		if set[x] {
			return true
		}
	}
	return false
}

func parseAddrs(s string) []string {
	var out []string
	if list, err := mail.ParseAddressList(s); err == nil {
		for _, x := range list {
			out = append(out, strings.ToLower(x.Address))
		}
		return out
	}
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if x = strings.ToLower(strings.Trim(x, "<>\"")); strings.Contains(x, "@") {
			out = append(out, x)
		}
	}
	return out
}
