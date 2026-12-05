package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/bronkra"
	"github.com/z354prance/watchpost/internal/investigate"
)

// Mail review. New reports from watched folders don't open cases on their
// own: they wait here with what Watchpost worked out (the reported target,
// the kind of request and its due date, a related case) as suggestions.
// Someone reads each one and creates a case from it (a prefilled form to
// check), adds it to an existing case, or dismisses it with a reason. Replies
// to a case still join it automatically; junk waits on its own tab.

// emailPlan is what Watchpost works out from a reported email: what a case
// opened from it would look like.
type emailPlan struct {
	Kind, Target, ReportedAs string
	Title, Summary           string
	Reporter, Where          string
	Cats                     []string
	ReqType, Due             string
	Internal                 bool
	SenderAddr               string // the reporter's address (a forward's original sender)
	ICANNRound               int    // -1: not an ICANN notice
	ICANNReplyBy             string // stated in the notice
	Rep                      investigate.Reported
	Fresh, Quoted            string
	Subject                  string
	An                       investigate.EmailAnalysis
	JoinID                   int64 // an open case it looks related to
	JoinWhy                  string
}

// planEmailCase works out the case for a reported email without creating it.
func (a *App) planEmailCase(ctx context.Context, m *MailWatch, an investigate.EmailAnalysis, subject, text string) emailPlan {
	body := text
	if body == "" {
		body = an.BodyText
	}
	fresh, quoted := splitQuoted(body)
	fresh = strings.TrimSpace(fresh)
	// A colleague's forward: the report is in the forwarded part, and the
	// person who reported it is its original sender.
	internal := isInternal(senderAddr(an.From))
	reporter, sender := an.From, senderAddr(an.From)
	scanFresh := fresh
	if internal {
		if quoted != "" {
			scanFresh = strings.TrimSpace(fresh + "\n\n" + quoted)
		}
		if as, addr := forwardedReporter(body); addr != "" {
			reporter, sender = as+" (forwarded by "+an.From+")", addr
		} else {
			sender = "" // written internally: matching by sender doesn't apply
		}
	}
	when := time.Now()
	if an.SentAt != nil {
		when = *an.SentAt
	}
	ours, ourDomains := a.ourAddresses(ctx, m)
	exclude := []string{}
	for x := range ours {
		exclude = append(exclude, x)
	}
	for d := range ourDomains {
		exclude = append(exclude, d)
	}
	for _, list := range []string{an.From, an.To, an.Cc, an.ReplyTo} {
		exclude = append(exclude, parseAddrs(list)...)
	}
	// The company's own domains are never what's reported.
	exclude = append(exclude, internalDomains()...)
	rep := investigate.FindReportedLinks(subject, scanFresh, body, an.Links, exclude)
	// The case opens on the root domain of the reported site (a subdomain
	// or a page link is trimmed to it), keeping what the report wrote.
	kind, target, reportedAs := "complaint", "", ""
	switch {
	case len(rep.Domains) > 0 && !investigate.WeakTarget(rep.Domains[0]):
		host := rep.Domains[0]
		kind, target = "domain", investigate.SiteDomain(host)
		reportedAs = rep.AsSent[host]
		if reportedAs == "" {
			reportedAs = host
		}
		if investigate.Refang(reportedAs) == target {
			reportedAs = "" // written exactly as the root domain
		}
	case len(rep.IPs) > 0:
		kind, target = "ip", rep.IPs[0]
	}
	p := emailPlan{Kind: kind, Target: target, ReportedAs: reportedAs, Reporter: reporter, Internal: internal,
		Rep: rep, Fresh: fresh, Quoted: quoted, Subject: subject, An: an}
	p.JoinID, p.JoinWhy = a.sameSenderSameTarget(ctx, sender, kind, target)
	cats := investigate.AbuseCategories(subject + "\n" + fresh)
	if rep.Disguised && !oneOf("phishing", cats) {
		// A link that shows one site and goes to another is phishing,
		// whatever language the email is in.
		cats = append([]string{"phishing"}, cats...)
	}
	p.Cats = cats
	// How long this kind of request has before it's due (Admin → Intake & triage).
	p.ReqType = requestType(subject, scanFresh, an.From, cats)
	ts := a.triageSettings(ctx)
	p.Due = a.dueFor(ts, p.ReqType)
	p.SenderAddr = sender
	if p.SenderAddr == "" {
		p.SenderAddr = senderAddr(an.From)
	}
	p.ICANNRound = -1
	if isICANN(p.SenderAddr) {
		// An ICANN Compliance notice: its own deadline, read from the notice
		// when it states one.
		p.ReqType = "icann_notice"
		p.ICANNRound, p.ICANNReplyBy = icannNotice(subject, scanFresh, time.Now().In(a.tz))
		p.Due = a.dueFor(ts, p.ReqType)
		if p.ICANNReplyBy != "" {
			p.Due = p.ICANNReplyBy // the notice's own deadline is the one that counts
		}
	}

	p.Title = investigate.StripSubjectPrefixes(subject)
	if p.Title == "" {
		p.Title = "Email from " + fallback(an.From, "an unknown sender")
	}
	p.Where = m.FolderPath
	if m.Address != "" {
		p.Where = m.Address + " (" + strings.ToLower(m.InboxLabel()) + ")"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Reported by %s to %s on %s. The sender and contents are as received and unverified; the full email is under Correspondence.",
		fallback(reporter, "an unknown sender"), p.Where, when.In(a.tz).Format("Jan 2, 2006 3:04 PM MST"))
	if internal {
		sb.WriteString("\n\nSent from inside the company; it may need a reply.")
	}
	switch {
	case p.ICANNReplyBy != "" && p.Due == p.ICANNReplyBy:
		fmt.Fprintf(&sb, "\n\nICANN Compliance %s: reply by %s, as stated in the notice.", icannRoundName(p.ICANNRound), p.Due)
	case p.ReqType == "icann_notice":
		fmt.Fprintf(&sb, "\n\nICANN Compliance %s: no reply-by date found in the notice, so due %s (%d working days, Admin → Intake & triage). Check the notice.", icannRoundName(p.ICANNRound), p.Due, ts.DueDays[p.ReqType])
	case p.Due != "":
		fmt.Fprintf(&sb, "\n\nDue %s: %s get %d working day(s) (Admin → Intake & triage).", p.Due, strings.ToLower(requestTypeNames[p.ReqType]), ts.DueDays[p.ReqType])
	}
	if len(cats) > 0 {
		fmt.Fprintf(&sb, "\n\nAppears to be about: %s.", strings.Join(cats, ", "))
	}
	if target != "" {
		fmt.Fprintf(&sb, "\n\nReported %s: %s", map[string]string{"domain": "domain", "ip": "IP address"}[kind], target)
		if reportedAs != "" {
			fmt.Fprintf(&sb, "\nAs sent: %s", reportedAs)
			if h := rep.Domains[0]; h != target && investigate.Refang(reportedAs) != h {
				fmt.Fprintf(&sb, " (site %s)", h)
			}
		}
		if kind == "domain" && investigate.OnPlatform(target) {
			fmt.Fprintf(&sb, "\nThis site is hosted on %s; report it to the platform as well as the site's host.", investigate.RegisteredDomain(target))
		}
		if kind == "domain" && len(rep.Domains) > 1 {
			fmt.Fprintf(&sb, "\nOther domains in the email: %s", strings.Join(firstNStr(rep.Domains[1:], 10), ", "))
		} else if kind != "domain" && len(rep.Domains) > 0 {
			fmt.Fprintf(&sb, "\nDomains in the email: %s", strings.Join(firstNStr(rep.Domains, 10), ", "))
		}
		if len(rep.IPs) > 0 && kind != "ip" {
			fmt.Fprintf(&sb, "\nIP addresses in the email: %s", strings.Join(rep.IPs, ", "))
		}
		if len(rep.URLs) > 0 {
			fmt.Fprintf(&sb, "\nLinks in the email:\n- %s", strings.Join(firstNStr(rep.URLs, 10), "\n- "))
		}
	} else {
		sb.WriteString("\n\nNo reported domain or IP address was found in the email, so this is a complaint case. Set the target once it's known.")
		if len(rep.Domains) > 0 {
			fmt.Fprintf(&sb, "\nDomains in the email (the sender's own or signature links, so not used as the target): %s", strings.Join(firstNStr(rep.Domains, 10), ", "))
		}
	}
	if fresh != "" {
		f := fresh
		if r := []rune(f); len(r) > 3000 {
			f = string(r[:3000]) + "…"
		}
		sb.WriteString("\n\nMessage:\n" + f)
	}
	p.Summary = sb.String()
	return p
}

// caseChoice is what the reviewer settled on in the Create case form.
type caseChoice struct {
	Kind, Target, Title, Summary string
	Priority, Due                string
	Assignee                     int64
	Tags                         []string
}

// createCaseFromPlan opens the case a reviewer checked. The AI write-up, when
// on, may add to the summary, raise the priority and bring the due date
// earlier, but keeps the reviewer's title, type and target.
func (a *App) createCaseFromPlan(ctx context.Context, m *MailWatch, p emailPlan, ch caseChoice, by int64) (int64, string, error) {
	reportedAs := p.ReportedAs
	if ch.Target != p.Target {
		reportedAs = "" // the reviewer chose another target
	}
	var assignee, dueArg any
	if ch.Assignee > 0 {
		assignee = ch.Assignee
	}
	if ch.Due != "" {
		dueArg = ch.Due
	}
	var id int64
	var ref string
	var version int
	err := a.db().QueryRowContext(ctx, `INSERT INTO cases (ref, kind, title, target, summary, reporter, priority, assignee_id, created_by, status, group_id,
		inbox_address, inbox_kind, letterhead_id, reported_as, due_on)
		VALUES ('WP-' || nextval('case_number_seq'), $1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $7::bigint IS NULL THEN 'new' ELSE 'investigating' END, $9, $10, $11, $12, $13, $14::date)
		RETURNING id, ref, version`, ch.Kind, clip(ch.Title, 200), clip(ch.Target, 2000), clip(ch.Summary, 20000), clip(p.Reporter, 500), ch.Priority, assignee, by, nullID(m.GroupID),
		m.Address, m.InboxKind, nullID(m.LetterheadID), clip(reportedAs, 500), dueArg).Scan(&id, &ref, &version)
	if err != nil {
		return 0, "", err
	}
	tags := append(append(strings.Split(m.Tags, ","), "watched-folder", m.InboxKind+"-inbox"), p.Cats...)
	if p.Internal {
		tags = append(tags, "internal")
	}
	if p.ReqType != "abuse_report" && p.ReqType != "complaint" {
		tags = append(tags, strings.ReplaceAll(p.ReqType, "_", "-"))
	}
	if p.ICANNRound > 0 {
		tags = append(tags, fmt.Sprintf("icann-round-%d", p.ICANNRound))
	}
	tags = append(tags, ch.Tags...)
	for _, t := range tags {
		if t = normTag(t); t != "" {
			a.db().ExecContext(ctx, `INSERT INTO case_tags VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, t)
		}
	}
	if ch.Assignee > 0 {
		a.db().ExecContext(ctx, `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, ch.Assignee)
	}
	what := "complaint case"
	if ch.Target != "" {
		what = ch.Kind + " case for " + ch.Target
		if reportedAs != "" {
			what += " (reported as " + reportedAs + ")"
		}
	}
	a.event(ctx, id, by, "created", fmt.Sprintf("%s from %s, after review · %s", what, p.Where, clip(p.Subject, 120)))
	// The watch's own checklist, and those for this kind of request.
	for _, t := range a.checklistTemplates(ctx, true) {
		if t.ID == m.ChecklistID || t.ForType(p.ReqType) {
			a.addChecklist(ctx, id, 0, t.Name, t.Steps)
		}
	}
	// The same lookups a hand-made case runs: DNS, RDAP and Where to report.
	if ch.Target != "" && ch.Kind != "complaint" {
		lk := []string{"dns", "rdap", "contacts"}
		if ch.Kind == "ip" {
			lk = []string{"rdap", "network", "contacts"}
		}
		a.startLookups(id, ch.Kind, ch.Target, 0, lk)
		a.autoTakedown(ctx, id, ch.Kind, ch.Target)
		// A subdomain can be hosted apart from its root domain.
		if ch.Kind == "domain" && ch.Target == p.Target && len(p.Rep.Domains) > 0 && p.Rep.Domains[0] != ch.Target {
			a.startLookups(id, "domain", p.Rep.Domains[0], 0, []string{"dns", "contacts"})
		}
	}
	a.startWriteup(writeupInput{CaseID: id, Version: version, Watch: m, Email: p.An, Subject: p.Subject, Fresh: p.Fresh, Quoted: p.Quoted,
		Rep: p.Rep, Kind: ch.Kind, Target: ch.Target, ReportedAs: reportedAs, Summary: ch.Summary, Title: ch.Title, KeepFields: true})
	return id, ref, nil
}

// queueReview puts a message in Mail review (or its Junk tab) with what
// Watchpost suggests for it. It returns the review item's id.
func (a *App) queueReview(ctx context.Context, m *MailWatch, f bronkra.Found, raw []byte, text string, truncated bool,
	an investigate.EmailAnalysis, subject string, junk bool, note string, suggestID int64, suggestWhy string) int64 {
	p := a.planEmailCase(ctx, m, an, subject, text)
	if suggestID == 0 && p.JoinID > 0 {
		suggestID, suggestWhy = p.JoinID, p.JoinWhy
	}
	var due any
	if p.Due != "" {
		due = p.Due
	}
	var received any
	if an.SentAt != nil {
		received = *an.SentAt
	}
	var id int64
	var round, replyBy any
	if p.ICANNRound >= 0 {
		round = p.ICANNRound
	}
	if p.ICANNReplyBy != "" {
		replyBy = p.ICANNReplyBy
	}
	err := a.db().QueryRowContext(context.WithoutCancel(ctx), `INSERT INTO mail_review (watch_id, remote_key, message_id, subject, sender, received_at,
		raw, body_text, truncated, junk, note, kind, target, title, request_type, due_on, suggest_case_id, suggest_why,
		sender_addr, icann_round, icann_reply_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::date,$17,$18,$19,$20,$21::date)
		ON CONFLICT (watch_id, remote_key) DO UPDATE SET junk=EXCLUDED.junk, note=EXCLUDED.note
			WHERE mail_review.status='waiting'
		RETURNING id`,
		m.ID, watchKey(f), clip(strings.TrimSpace(an.MessageID), 500), clip(subject, 300), clip(fallback(p.Reporter, an.From), 500), received,
		raw, text, truncated, junk, clip(note, 500), p.Kind, clip(p.Target, 500), clip(p.Title, 200), p.ReqType, due,
		nullID(suggestID), clip(suggestWhy, 300), strings.ToLower(clip(p.SenderAddr, 300)), round, replyBy).Scan(&id)
	if err != nil {
		// Already reviewed: find it rather than queue it twice.
		a.db().QueryRowContext(ctx, `SELECT id FROM mail_review WHERE watch_id=$1 AND remote_key=$2`, m.ID, watchKey(f)).Scan(&id)
		if id == 0 {
			a.log.Printf("mail review: queueing %s: %v", watchKey(f), err)
		}
		return id
	}
	if !junk {
		a.reviewPrecheckLater(id, p.Kind, p.Target)
	}
	return id
}

// ReviewItem is one email in Mail review.
type ReviewItem struct {
	ID          int64
	WatchID     int64
	WatchName   string
	Folder      string
	RemoteKey   string
	Subject     string
	Sender      string
	Received    *time.Time
	Queued      time.Time
	Junk        bool
	Note        string
	Kind        string
	Target      string
	Title       string
	ReqType     string
	Due         *time.Time
	SuggestID   int64
	SuggestRef  string
	SuggestText string
	SuggestWhy  string
	Status      string
	CaseRef     string
	Dismissed   string
	HandledBy   string
	HandledAt   *time.Time
	ClaimedByID int64
	ClaimedBy   string
	ClaimedAt   *time.Time
	Truncated   bool
	Precheck    *Precheck
	ICANNRound  *int
	ICANNBy     *time.Time
	SenderAddr  string
}

// ICANNLabel names the notice's round, for ICANN Compliance emails.
func (r ReviewItem) ICANNLabel() string {
	if r.ICANNRound == nil {
		return ""
	}
	return icannRoundName(*r.ICANNRound)
}

func (r ReviewItem) ReqName() string { return requestTypeNames[r.ReqType] }

const reviewCols = `r.id, COALESCE(r.watch_id,0), COALESCE(w.name,''), COALESCE(w.folder_path,''), r.remote_key, r.subject, r.sender, r.received_at, r.created_at,
	r.junk, r.note, r.kind, r.target, r.title, r.request_type, r.due_on, COALESCE(r.suggest_case_id,0), COALESCE(sc.ref,''), COALESCE(sc.title,''), r.suggest_why,
	r.status, COALESCE(hc.ref,''), r.dismiss_reason, COALESCE(NULLIF(hu.name,''), hu.email, ''), r.handled_at,
	COALESCE(r.claimed_by,0), COALESCE(NULLIF(cu.name,''), cu.email, ''), r.claimed_at, r.truncated,
	r.precheck, r.icann_round, r.icann_reply_by, r.sender_addr`

const reviewFrom = ` FROM mail_review r
	LEFT JOIN mail_watches w ON w.id=r.watch_id
	LEFT JOIN cases sc ON sc.id=r.suggest_case_id
	LEFT JOIN case_rows hc ON hc.id=r.case_id
	LEFT JOIN users hu ON hu.id=r.handled_by
	LEFT JOIN users cu ON cu.id=r.claimed_by `

func (a *App) reviewItems(ctx context.Context, where string, args ...any) []ReviewItem {
	rows, err := a.db().QueryContext(ctx, `SELECT `+reviewCols+reviewFrom+where, args...)
	if err != nil {
		a.log.Printf("mail review: %v", err)
		return nil
	}
	defer rows.Close()
	var out []ReviewItem
	for rows.Next() {
		var it ReviewItem
		var pc []byte
		var round sql.NullInt64
		if err := rows.Scan(&it.ID, &it.WatchID, &it.WatchName, &it.Folder, &it.RemoteKey, &it.Subject, &it.Sender, &it.Received, &it.Queued,
			&it.Junk, &it.Note, &it.Kind, &it.Target, &it.Title, &it.ReqType, &it.Due, &it.SuggestID, &it.SuggestRef, &it.SuggestText, &it.SuggestWhy,
			&it.Status, &it.CaseRef, &it.Dismissed, &it.HandledBy, &it.HandledAt,
			&it.ClaimedByID, &it.ClaimedBy, &it.ClaimedAt, &it.Truncated,
			&pc, &round, &it.ICANNBy, &it.SenderAddr); err != nil {
			a.log.Printf("mail review scan: %v", err)
			continue
		}
		if len(pc) > 0 {
			it.Precheck = &Precheck{}
			if json.Unmarshal(pc, it.Precheck) != nil {
				it.Precheck = nil
			}
		}
		if round.Valid {
			n := int(round.Int64)
			it.ICANNRound = &n
		}
		out = append(out, it)
	}
	return out
}

func (a *App) reviewItem(ctx context.Context, id int64) *ReviewItem {
	items := a.reviewItems(ctx, `WHERE r.id=$1`, id)
	if len(items) == 0 {
		return nil
	}
	return &items[0]
}

// reviewRaw loads the stored message.
func (a *App) reviewRaw(ctx context.Context, id int64) (raw []byte, text string, err error) {
	err = a.db().QueryRowContext(ctx, `SELECT raw, body_text FROM mail_review WHERE id=$1`, id).Scan(&raw, &text)
	return
}

var errReviewHandled = errors.New("someone has already dealt with this email")

// attachReviewed saves a reviewed email in a case, with its attachments, as
// the watched folder would have.
func (a *App) attachReviewed(ctx context.Context, it *ReviewItem, caseID int64, u *User) string {
	raw, text, err := a.reviewRaw(ctx, it.ID)
	if err != nil {
		return "the email couldn't be loaded"
	}
	in := incoming{CaseID: caseID, UserID: u.ID, Name: cleanName(clip(it.Subject, 80)) + ".eml", Data: raw, Dir: "received", RemoteKey: it.RemoteKey}
	if it.Truncated {
		in.SourceNote = shortenedNote
		in.Text = text
	}
	if _, skip, err := a.saveConversationEmail(ctx, in); err != nil {
		a.log.Printf("mail review %d: saving email: %v", it.ID, err)
	} else if skip != "" {
		a.log.Printf("mail review %d: %s", it.ID, skip)
	}
	an := investigate.AnalyzeEmail(raw)
	if isInternal(senderAddr(an.From)) {
		a.internalReplyFollowup(ctx, caseID, it.Subject, an.From)
	}
	origin := fmt.Sprintf("From the watched folder %s (Bronkra), via Mail review", it.Folder)
	var notes []string
	if !it.Truncated {
		res := a.importAttachments(ctx, caseID, u.ID, raw, origin)
		if len(res.Added) > 0 {
			notes = append(notes, fmt.Sprintf("%d attachment(s) copied to evidence", len(res.Added)))
		}
	} else if m := a.mailWatch(ctx, it.WatchID); m != nil {
		// Bronkra shortened the copy: fetch the attachments through it.
		if rest, ok := strings.CutPrefix(it.RemoteKey, "bronkra:"); ok {
			if _, msgID, ok := strings.Cut(rest, ":"); ok {
				if client, _, err := a.mailClient(ctx, m.OwnerID); err == nil {
					if msg, err := client.GetMessage(ctx, msgID); err == nil {
						calls := 0
						copied, missing := a.copyBronkraAttachments(ctx, client, caseID, msg, origin, &calls)
						if copied > 0 {
							notes = append(notes, fmt.Sprintf("%d attachment(s) copied through Bronkra", copied))
						}
						if len(missing) > 0 {
							notes = append(notes, "not copied: "+strings.Join(missing, ", "))
						}
					}
				}
			}
		}
	}
	return strings.Join(notes, "; ")
}

// finishReview records the decision on the review item, the watched folder's
// list and the sorter.
func (a *App) finishReview(ctx context.Context, it *ReviewItem, u *User, status string, caseID int64, reason string) error {
	res, err := a.db().ExecContext(ctx, `UPDATE mail_review SET status=$2, case_id=$3, dismiss_reason=$4, handled_by=$5, handled_at=now()
		WHERE id=$1 AND status='waiting'`, it.ID, status, nullID(caseID), clip(reason, 300), u.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errReviewHandled
	}
	outcome := map[string]string{"created": "created", "added": "added", "dismissed": "dismissed"}[status]
	a.db().ExecContext(ctx, `UPDATE mail_watch_items SET outcome=$3, case_id=$4, note=$5 WHERE watch_id=$1 AND remote_key=$2`,
		it.WatchID, it.RemoteKey, outcome, nullID(caseID), clip(reviewNote(status, reason, u), 1000))
	switch {
	case status == "created" || status == "added":
		a.sorterTeach(ctx, it.RemoteKey, 0, "report", "mail review", false)
	case status == "dismissed" && reason == "Spam or junk":
		a.sorterTeach(ctx, it.RemoteKey, 0, "junk", "mail review", false)
	}
	return nil
}

func reviewNote(status, reason string, u *User) string {
	who := u.Display()
	switch status {
	case "created":
		return "Case opened after review by " + who
	case "added":
		return "Added to a case after review by " + who
	}
	return "Dismissed by " + who + ": " + reason
}

// reviewWaiting is the count shown in the navigation.
func (a *App) reviewWaiting(ctx context.Context) int {
	var n int
	a.db().QueryRowContext(ctx, `SELECT count(*) FROM mail_review WHERE status='waiting' AND NOT junk`).Scan(&n)
	return n
}
