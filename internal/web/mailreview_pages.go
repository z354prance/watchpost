package web

import (
	"context"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/z354prance/watchpost/internal/investigate"
)

var dismissReasons = []string{"Spam or junk", "Out of scope", "Duplicate or already handled", "No action needed", "Other"}

func (a *App) mailReviewPage(w http.ResponseWriter, r *http.Request, u *User) {
	a.mailReviewRender(w, r, u, 0)
}

func (a *App) mailReviewItemPage(w http.ResponseWriter, r *http.Request, u *User) {
	id := formID(r.PathValue("id"))
	if id == 0 {
		a.fail(w, errNotFound)
		return
	}
	a.mailReviewRender(w, r, u, id)
}

// reviewTabItems lists one tab of Mail review.
func (a *App) reviewTabItems(ctx context.Context, tab string) []ReviewItem {
	switch tab {
	case "junk":
		return a.reviewItems(ctx, `WHERE r.status='waiting' AND r.junk ORDER BY r.created_at DESC LIMIT 500`)
	case "handled":
		return a.reviewItems(ctx, `WHERE r.status<>'waiting' ORDER BY r.handled_at DESC NULLS LAST LIMIT 300`)
	}
	return a.reviewItems(ctx, `WHERE r.status='waiting' AND NOT r.junk ORDER BY r.created_at DESC LIMIT 500`)
}

func reviewTab(it *ReviewItem) string {
	switch {
	case it.Status != "waiting":
		return "handled"
	case it.Junk:
		return "junk"
	}
	return "waiting"
}

// mailReviewRender shows Mail review as a split screen: the list on the
// left, the selected email in the middle, and what to do with it on the right.
func (a *App) mailReviewRender(w http.ResponseWriter, r *http.Request, u *User, id int64) {
	ctx := r.Context()
	var it *ReviewItem
	tab := r.URL.Query().Get("tab")
	if id > 0 {
		if it = a.reviewItem(ctx, id); it == nil {
			a.fail(w, errNotFound)
			return
		}
		tab = reviewTab(it)
	}
	if !oneOf(tab, []string{"waiting", "junk", "handled"}) {
		tab = "waiting"
	}
	items := a.reviewTabItems(ctx, tab)
	if it == nil && len(items) > 0 {
		it = &items[0]
	}
	var waiting, junk int
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE NOT junk), count(*) FILTER (WHERE junk) FROM mail_review WHERE status='waiting'`).Scan(&waiting, &junk)
	ts := a.triageSettings(ctx)
	trusted := map[int64]bool{}
	for _, x := range items {
		if isTrusted(ts.TrustedReporters, x.SenderAddr) {
			trusted[x.ID] = true
		}
	}
	data := map[string]any{"Section": "mail", "Tab": tab, "Items": items, "Waiting": waiting, "Junk": junk,
		"Reasons": dismissReasons, "Trusted": trusted}
	if it != nil {
		// Neighbours, so J/K move through the list and actions open the next email.
		for i := range items {
			if items[i].ID == it.ID {
				if i+1 < len(items) {
					data["NextID"] = items[i+1].ID
				} else if i > 0 {
					data["NextID"] = items[i-1].ID
				}
				if i > 0 {
					data["PrevID"] = items[i-1].ID
				}
			}
		}
		if err := a.reviewDetail(ctx, it, u, ts, data); err != nil {
			a.fail(w, err)
			return
		}
	}
	title := "Mail review"
	if it != nil {
		title = clip(it.Subject, 60) + " · Mail review"
	}
	a.render(w, r, u, "mail_review", title, data)
}

// ReviewTrack is a sender's record: how many of their reports were acted on.
type ReviewTrack struct{ Total, Acted int }

func (a *App) reviewDetail(ctx context.Context, it *ReviewItem, u *User, ts TriageSettings, data map[string]any) error {
	raw, text, err := a.reviewRaw(ctx, it.ID)
	if err != nil {
		return err
	}
	an := investigate.AnalyzeEmail(raw)
	body := text
	if body == "" {
		body = an.BodyText
	}
	fresh, quoted := splitQuoted(body)
	var images []ReviewImage
	for i, att := range an.Attachments {
		if reviewImageType(att.Type) {
			images = append(images, ReviewImage{N: i, Name: fallback(att.Name, att.Type)})
		}
	}
	var track ReviewTrack
	if it.SenderAddr != "" {
		a.db().QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE status IN ('created','added'))
			FROM mail_review WHERE sender_addr=$1 AND status<>'waiting'`, it.SenderAddr).Scan(&track.Total, &track.Acted)
	}
	data["Item"] = it
	data["An"] = an
	data["Fresh"] = strings.TrimSpace(fresh)
	data["Quoted"] = strings.TrimSpace(quoted)
	data["Images"] = images
	data["Files"] = an.Attachments
	data["IsTrusted"] = isTrusted(ts.TrustedReporters, it.SenderAddr)
	data["Track"] = track
	data["Kinds"] = kinds
	data["Priorities"] = priorities
	if it.Status != "waiting" {
		return nil
	}
	var m *MailWatch
	if it.WatchID > 0 {
		m = a.mailWatch(ctx, it.WatchID)
	}
	if m == nil {
		m = &MailWatch{Priority: "normal", InboxKind: "abuse"}
	}
	p := a.planEmailCase(ctx, m, an, it.Subject, text)
	people, _ := a.people(ctx, true)
	assignee := u.ID // whoever creates it usually works it
	data["Plan"] = p
	data["Links"] = firstNStr(p.Rep.URLs, 15)
	data["People"] = people
	data["Assignee"] = assignee
	data["Priority"] = fallback(m.Priority, "normal")
	data["ReqName"] = requestTypeNames[p.ReqType]
	data["Due"] = p.Due
	// Open cases sharing this target's hosting, for a hint about campaigns.
	if it.Precheck != nil && len(it.Precheck.IPs) > 0 {
		var n int
		var ips []string
		for _, ip := range it.Precheck.IPs {
			if !genericSignal("ip", ip) {
				ips = append(ips, ip)
			}
		}
		a.db().QueryRowContext(ctx, `SELECT count(DISTINCT s.case_id) FROM case_signals s JOIN cases c ON c.id=s.case_id
			WHERE c.status<>'closed' AND s.kind='ip' AND s.value = ANY($1)`, pq.Array(ips)).Scan(&n)
		data["SharedHosting"] = n
	}
	return nil
}

func reviewImageType(t string) bool {
	switch strings.ToLower(t) {
	case "image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp":
		return true
	}
	return false
}

// mailReviewImage shows a picture attached to the email, after checking the
// bytes really are that kind of image (never SVG or anything scriptable).
func (a *App) mailReviewImage(w http.ResponseWriter, r *http.Request, u *User) {
	raw, _, err := a.reviewRaw(r.Context(), formID(r.PathValue("id")))
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	_, body, ok := investigate.ExtractAttachment(raw, int(formID(r.PathValue("n"))))
	if !ok {
		a.fail(w, errNotFound)
		return
	}
	ct := http.DetectContentType(body)
	if !reviewImageType(ct) {
		a.fail(w, errNotFound)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Write(body)
}

func (a *App) mailReviewEml(w http.ResponseWriter, r *http.Request, u *User) {
	it := a.reviewItem(r.Context(), formID(r.PathValue("id")))
	if it == nil {
		a.fail(w, errNotFound)
		return
	}
	raw, _, err := a.reviewRaw(r.Context(), it.ID)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": cleanName(clip(it.Subject, 80)) + ".eml"}))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Write(raw)
}

// takeReview stops two people acting on the same email at once: it marks the
// item as being handled for two minutes, or says someone else got there first.
func (a *App) takeReview(r *http.Request, id int64, u *User) bool {
	res, err := a.db().ExecContext(r.Context(), `UPDATE mail_review SET handled_by=$2, handled_at=now()
		WHERE id=$1 AND status='waiting' AND (handled_at IS NULL OR handled_at < now() - interval '2 minutes' OR handled_by=$2)`, id, u.ID)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

func (a *App) releaseReview(r *http.Request, id int64) {
	a.db().ExecContext(r.Context(), `UPDATE mail_review SET handled_by=NULL, handled_at=NULL WHERE id=$1 AND status='waiting'`, id)
}

func (a *App) mailReviewAction(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	it := a.reviewItem(ctx, formID(r.PathValue("id")))
	if it == nil {
		a.fail(w, errNotFound)
		return
	}
	back := fmt.Sprintf("/mail-review/%d", it.ID)
	// After deciding, open the next email in the list.
	next := back
	if n := formID(r.FormValue("next")); n > 0 {
		next = fmt.Sprintf("/mail-review/%d", n)
	} else {
		next = "/mail-review"
	}
	done := func(msg string) {
		flash(w, msg)
		http.Redirect(w, r, back, http.StatusSeeOther)
	}
	fail := func(msg string) {
		flashErr(w, msg)
		http.Redirect(w, r, back, http.StatusSeeOther)
	}
	action := r.FormValue("action")
	if action == "restore" {
		if it.Status != "dismissed" {
			fail("Only dismissed emails can be brought back.")
			return
		}
		a.db().ExecContext(ctx, `UPDATE mail_review SET status='waiting', dismiss_reason='', handled_by=NULL, handled_at=NULL WHERE id=$1 AND status='dismissed'`, it.ID)
		a.db().ExecContext(ctx, `UPDATE mail_watch_items SET outcome='review', note='Brought back to Mail review by '||$3 WHERE watch_id=$1 AND remote_key=$2`, it.WatchID, it.RemoteKey, u.Display())
		a.event(ctx, 0, u.ID, "mail review", "Brought back: "+clip(it.Subject, 120))
		done("Brought back to Mail review.")
		return
	}
	if it.Status != "waiting" {
		fail("This email has already been dealt with.")
		return
	}
	switch action {
	case "claim":
		a.db().ExecContext(ctx, `UPDATE mail_review SET claimed_by=$2, claimed_at=now() WHERE id=$1`, it.ID, u.ID)
		done("You're looking at this one; others will see your name on it.")
	case "unclaim":
		a.db().ExecContext(ctx, `UPDATE mail_review SET claimed_by=NULL, claimed_at=NULL WHERE id=$1`, it.ID)
		done("Released.")
	case "junk", "notjunk":
		junk := action == "junk"
		a.db().ExecContext(ctx, `UPDATE mail_review SET junk=$2 WHERE id=$1`, it.ID, junk)
		label := map[bool]string{true: "junk", false: "report"}[junk]
		a.sorterTeach(ctx, it.RemoteKey, 0, label, "mail review", false)
		flash(w, map[bool]string{true: "Moved to Junk.", false: "Moved to the review list."}[junk])
		http.Redirect(w, r, next, http.StatusSeeOther)
	case "dismiss":
		reason := strings.TrimSpace(r.FormValue("reason"))
		if !oneOf(reason, dismissReasons) {
			fail("Choose why it's being dismissed.")
			return
		}
		if extra := strings.TrimSpace(r.FormValue("reason_note")); extra != "" {
			reason += ": " + clip(extra, 200)
		} else if reason == "Other" {
			fail("Say why, for Other.")
			return
		}
		if err := a.finishReview(ctx, it, u, "dismissed", 0, reason); err != nil {
			fail(err.Error())
			return
		}
		a.event(ctx, 0, u.ID, "mail review", "Dismissed ("+reason+"): "+clip(it.Subject, 120))
		flash(w, "Dismissed. It's kept under Handled and can be brought back.")
		http.Redirect(w, r, next, http.StatusSeeOther)
	case "add":
		c, err := a.loadCase(ctx, strings.TrimSpace(r.FormValue("into")), u)
		if err != nil {
			fail("No case " + clip(r.FormValue("into"), 40) + " was found. Use its case ID, for example WP-1234.")
			return
		}
		if !a.takeReview(r, it.ID, u) {
			fail("Someone else is dealing with this email right now.")
			return
		}
		notes := a.attachReviewed(ctx, it, c.ID, u)
		if err := a.finishReview(ctx, it, u, "added", c.ID, ""); err != nil {
			a.releaseReview(r, it.ID)
			fail(err.Error())
			return
		}
		detail := clip(it.Subject, 160)
		if notes != "" {
			detail += " (" + notes + ")"
		}
		a.event(ctx, c.ID, u.ID, "email added", "From Mail review: "+detail)
		a.scheduleIndex(c.ID)
		flash(w, "Added to "+c.Ref+".")
		if r.FormValue("stay") == "1" {
			http.Redirect(w, r, caseURL(c, "correspondence"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	case "create":
		ch, msg := reviewChoice(r)
		if msg != "" {
			fail(msg)
			return
		}
		m := a.mailWatch(ctx, it.WatchID)
		if m == nil {
			m = &MailWatch{Priority: "normal", InboxKind: "abuse", OwnerID: u.ID}
		}
		raw, text, err := a.reviewRaw(ctx, it.ID)
		if err != nil {
			a.fail(w, err)
			return
		}
		if !a.takeReview(r, it.ID, u) {
			fail("Someone else is dealing with this email right now.")
			return
		}
		p := a.planEmailCase(ctx, m, investigate.AnalyzeEmail(raw), it.Subject, text)
		id, ref, err := a.createCaseFromPlan(ctx, m, p, ch, u.ID)
		if err != nil {
			a.releaseReview(r, it.ID)
			fail("Couldn't open the case: " + err.Error())
			return
		}
		notes := a.attachReviewed(ctx, it, id, u)
		if err := a.finishReview(ctx, it, u, "created", id, ""); err != nil {
			a.log.Printf("mail review %d: %v", it.ID, err)
		}
		msg = "Opened " + ref + " from the email."
		if notes != "" {
			msg += " " + strings.ToUpper(notes[:1]) + notes[1:] + "."
		}
		flash(w, msg)
		if r.FormValue("stay") == "1" {
			http.Redirect(w, r, "/cases/"+ref, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	default:
		fail("Choose what to do with this email.")
	}
}

// reviewChoice reads and checks the Create case form.
func reviewChoice(r *http.Request) (caseChoice, string) {
	ch := caseChoice{
		Kind:     r.FormValue("kind"),
		Title:    strings.TrimSpace(clip(r.FormValue("title"), 200)),
		Target:   strings.TrimSpace(clip(investigate.Refang(r.FormValue("target")), 2000)),
		Summary:  clip(r.FormValue("summary"), 20000),
		Priority: r.FormValue("priority"),
		Due:      strings.TrimSpace(r.FormValue("due_on")),
		Assignee: formID(r.FormValue("assignee")),
	}
	if !oneOf(ch.Kind, kinds) || !oneOf(ch.Priority, priorities) {
		return ch, "Choose a case type and priority."
	}
	if ch.Kind == "complaint" {
		ch.Target = ""
	} else if ch.Target == "" {
		return ch, "Enter the " + ch.Kind + " this case is about, or make it a complaint case."
	}
	switch ch.Kind {
	case "ip":
		addr, err := netip.ParseAddr(ch.Target)
		if err != nil {
			return ch, "That is not a valid IP address."
		}
		ch.Target = addr.String()
	case "domain":
		ch.Target = strings.ToLower(strings.TrimSuffix(ch.Target, "."))
	}
	if ch.Title == "" {
		return ch, "Give the case a title."
	}
	if ch.Due != "" {
		if _, err := time.Parse("2006-01-02", ch.Due); err != nil {
			return ch, "The due date isn't a valid date."
		}
	}
	for _, t := range strings.Split(r.FormValue("tags"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			ch.Tags = append(ch.Tags, t)
		}
	}
	return ch, ""
}

// mailReviewBulk acts on several emails at once.
func (a *App) mailReviewBulk(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	r.ParseForm()
	ids := formIDs(r)
	back := "/mail-review"
	if t := r.FormValue("tab"); oneOf(t, []string{"junk", "handled"}) {
		back += "?tab=" + t
	}
	if len(ids) == 0 {
		flashErr(w, "Tick at least one email.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	var items []*ReviewItem
	for _, id := range ids {
		if it := a.reviewItem(ctx, id); it != nil && it.Status == "waiting" {
			items = append(items, it)
		}
	}
	n := 0
	switch r.FormValue("action") {
	case "add":
		c, err := a.loadCase(ctx, strings.TrimSpace(r.FormValue("into")), u)
		if err != nil {
			flashErr(w, "Enter the case ID to add the emails to, for example WP-1234.")
			break
		}
		var subjects []string
		for _, it := range items {
			if !a.takeReview(r, it.ID, u) {
				continue
			}
			a.attachReviewed(ctx, it, c.ID, u)
			if a.finishReview(ctx, it, u, "added", c.ID, "") == nil {
				n++
				subjects = append(subjects, clip(it.Subject, 60))
			}
		}
		if n > 0 {
			a.event(ctx, c.ID, u.ID, "email added", fmt.Sprintf("%d email(s) from Mail review: %s", n, clip(strings.Join(subjects, "; "), 400)))
			a.scheduleIndex(c.ID)
		}
		flash(w, fmt.Sprintf("Added %d email(s) to %s.", n, c.Ref))
	case "dismiss":
		reason := r.FormValue("reason")
		if !oneOf(reason, dismissReasons) || reason == "Other" {
			flashErr(w, "Choose why they're being dismissed.")
			break
		}
		for _, it := range items {
			if a.finishReview(ctx, it, u, "dismissed", 0, reason) == nil {
				n++
			}
		}
		a.event(ctx, 0, u.ID, "mail review", fmt.Sprintf("Dismissed %d email(s): %s", n, reason))
		flash(w, fmt.Sprintf("Dismissed %d email(s).", n))
	case "claim":
		for _, it := range items {
			a.db().ExecContext(ctx, `UPDATE mail_review SET claimed_by=$2, claimed_at=now() WHERE id=$1`, it.ID, u.ID)
			n++
		}
		flash(w, fmt.Sprintf("You're looking at %d email(s).", n))
	case "junk", "notjunk":
		junk := r.FormValue("action") == "junk"
		for _, it := range items {
			a.db().ExecContext(ctx, `UPDATE mail_review SET junk=$2 WHERE id=$1`, it.ID, junk)
			a.sorterTeach(ctx, it.RemoteKey, 0, map[bool]string{true: "junk", false: "report"}[junk], "mail review", false)
			n++
		}
		flash(w, fmt.Sprintf("Moved %d email(s) %s.", n, map[bool]string{true: "to Junk", false: "to the review list"}[junk]))
	default:
		flashErr(w, "Choose what to do with the ticked emails.")
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ReviewImage is a picture attached to a reviewed email, shown inline.
type ReviewImage struct {
	N    int
	Name string
}
