package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// Replies to the reporter: short, ready-to-paste messages signed as the
// company the case belongs to (the letterhead of the inbox it came in on).
// They never mention the case number, which is internal. Copying one saves
// it as a draft letter, so Watchpost can spot it in Sent Items and record it
// as sent.

type ReplyOption struct {
	Kind, Name    string
	Subject, Body string
	Recipient     string
	Thread        int64
}

var replyKinds = []struct{ Kind, Name string }{
	{"ack", "Acknowledgement"},
	{"ack_le", "Acknowledgement (law enforcement or legal)"},
	{"actioned", "Action taken"},
	{"no_action", "Couldn't confirm a violation"},
	{"not_ours", "Not registered with us"},
	{"more_info", "Ask for more information"},
}

// replySignature is the sign-off: the company and the team.
func (a *App) replySignature(ctx context.Context, c *Case) string {
	lh := a.letterhead(ctx, c.LetterheadID)
	org := strings.TrimSpace(lh.OrgName)
	if org == "" {
		org = "[company name]"
	}
	team := "Abuse Team"
	if c.InboxKind == "compliance" {
		team = "Compliance Team"
	}
	return "Regards,\n" + org + " " + team
}

func (a *App) replyOptions(ctx context.Context, c *Case) []ReplyOption {
	about := c.Target
	if about == "" {
		about = "the matter you raised"
	}
	recipient := senderAddr(c.Reporter)
	subject := "Your report about " + about
	var thread int64
	// Reply in the reporter's own conversation when there is one.
	for _, t := range threads(a.caseEmails(ctx, c.ID)) {
		for _, m := range t.Messages {
			if !m.Sent() && (recipient == "" || strings.Contains(strings.ToLower(m.From), strings.ToLower(recipient))) {
				thread = t.ID
				subject = "Re: " + strings.TrimSpace(subjectPrefixRe.ReplaceAllString(t.Subject, ""))
				if recipient == "" {
					recipient = senderAddr(m.From)
				}
				break
			}
		}
		if thread > 0 {
			break
		}
	}
	registrar := "the sponsoring registrar"
	if n, _, ok := a.caseRegistrar(ctx, c.ID, c.Target); ok {
		registrar = "the sponsoring registrar, " + n
	}
	sig := a.replySignature(ctx, c)
	bodies := map[string]string{
		"ack":       fmt.Sprintf("Hello,\n\nThank you for your report about %s. We have received it and are reviewing it under our policies. We will take appropriate action if a violation is confirmed.\n\n%s", about, sig),
		"ack_le":    fmt.Sprintf("Hello,\n\nThank you for your request regarding %s. We have received it and it is being reviewed. We will respond as soon as we can.\n\n%s", about, sig),
		"actioned":  fmt.Sprintf("Hello,\n\nThank you again for your report about %s. We have reviewed it and taken action in line with our policies.\n\n%s", about, sig),
		"no_action": fmt.Sprintf("Hello,\n\nThank you for your report about %s. Based on the information currently available, we were unable to confirm a violation of our policies. If you have further evidence, such as screenshots or the exact URLs where the abuse appears, please reply to this message.\n\n%s", about, sig),
		"not_ours":  fmt.Sprintf("Hello,\n\nThank you for your report about %s. This domain is not registered with us, so we are unable to act on it. Please send your report to %s, and to the hosting provider if the content is hosted elsewhere.\n\n%s", about, registrar, sig),
		"more_info": fmt.Sprintf("Hello,\n\nThank you for your report about %s. To investigate further, please send us the exact URLs where the abuse appears and any screenshots or other evidence you have.\n\n%s", about, sig),
	}
	var out []ReplyOption
	for _, k := range replyKinds {
		out = append(out, ReplyOption{Kind: k.Kind, Name: k.Name, Subject: subject, Body: bodies[k.Kind], Recipient: recipient, Thread: thread})
	}
	return out
}

// defaultReplyKind picks the reply that fits where the case stands.
func defaultReplyKind(c *Case, f *caseFacts) string {
	switch {
	case c.Status == "closed" && (c.Outcome == "Taken down" || c.Outcome == "Confirmed abuse"):
		return "actioned"
	case c.Status == "closed" && (c.Outcome == "Not abuse" || c.Outcome == "Insufficient evidence"):
		return "no_action"
	case hasTag(c, "other-registrar"):
		return "not_ours"
	case hasTag(c, "law-enforcement") || hasTag(c, "legal-request") || hasTag(c, "data-request"):
		return "ack_le"
	}
	return "ack"
}

// caseReply saves the chosen reply as a draft letter (once per text), so a
// copy sent from Outlook can be matched in Sent Items. Called when someone
// copies it, or opens it as a letter to edit.
func (a *App) caseReply(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	var opt *ReplyOption
	for _, o := range a.replyOptions(ctx, c) {
		if o.Kind == r.FormValue("kind") {
			o := o
			opt = &o
		}
	}
	if opt == nil {
		a.fail(w, errNotFound)
		return
	}
	var id int64
	if a.db().QueryRowContext(ctx, `SELECT id FROM letters WHERE case_id=$1 AND status='draft' AND body=$2 AND recipient=$3 ORDER BY id DESC LIMIT 1`,
		c.ID, opt.Body, opt.Recipient).Scan(&id) != nil {
		lh := a.letterhead(ctx, c.LetterheadID)
		if err := a.db().QueryRowContext(ctx, `INSERT INTO letters (case_id, thread_id, recipient, subject, body, created_by, letterhead_id) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.ID, nullID(opt.Thread), opt.Recipient, clip(opt.Subject, 300), opt.Body, u.ID, nullID(lh.ID)).Scan(&id); err != nil {
			a.fail(w, err)
			return
		}
		a.event(ctx, c.ID, u.ID, "reply drafted", opt.Name+" to "+fallback(opt.Recipient, "the reporter")+"; Watchpost will record it as sent when it appears in Sent Items")
	}
	if r.Header.Get("X-Requested-With") == "fetch" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/cases/%s/letters/%d", c.Ref, id), http.StatusSeeOther)
}
