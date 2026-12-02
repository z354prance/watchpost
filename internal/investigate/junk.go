package investigate

import (
	"bytes"
	"mime"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
)

// JunkCheck says whether a message to an abuse or compliance inbox is junk
// (an automatic reply, a newsletter or marketing, or mail a spam filter
// marked) rather than a report, and why. Strict also counts mail with no
// report-like wording at all, such as sales pitches.
type JunkCheck struct {
	Junk   bool
	Reason string
	Report bool // reads like a report (feedback report or report wording)
	// Hard: decided from headers or an unmistakable sign (automatic reply,
	// spam verdict, mailing list), which the learning sorter never overrules.
	Hard bool
}

var (
	autoReplySubject = regexp.MustCompile(`(?i)^\s*(automatic reply|auto(matic)?[- ]?(reply|response)|out of (the )?office|ooo\b|abwesenheitsnotiz|absence|r[ée]ponse automatique|respuesta autom[aá]tica|risposta automatica|i am (currently )?out of|on (annual )?leave|away from (the|my) office)`)
	unsubscribeText  = regexp.MustCompile(`(?i)\bunsubscribe\b|opt[- ]out|manage (your )?(email )?preferences|email preferences|you (are )?receiv(ed|ing) this (email|message) because|view (this email )?in (your )?browser`)
	marketingWords   = regexp.MustCompile(`(?i)\b(webinar|newsletter|special offer|limited time|discount|% off|promo(tion|tional)?|free trial|book a (demo|call|meeting)|schedule a (demo|call)|seo (services|agency|audit)|backlinks?|guest post|link building|lead generation|increase (your )?(traffic|sales|revenue)|marketing services|web design services|app development services|outsourc|pricing plans?|quick question about your|following up on my (last|previous) (email|message)|partnership opportunit|sponsor(ship|ed post))\b`)
	// Wording only a report uses: enough to keep even mailing-list mail.
	strongReport = regexp.MustCompile(`(?i)abuse (report|complaint|notice|notification)|report(ing)? (of )?(abuse|phishing|spam|malware|fraud)|phishing (site|page|url|link|domain|attack|campaign|email|kit)|(please|kindly|request(ing)?( that)? you|we ask (that )?you|could you) (take (it |this |the site )?down|remove|suspend|disable|terminate|block|investigate|act)|takedown|take[- ]down (request|notice)|(hosted|registered) (on|with|by|at) (you|your)|your (customer|client|user|network|service|server|registrant)|notice of (infringement|claimed infringement)|dmca|cease and desist|subpoena|court order|preservation (request|letter)|udrp|\b(spamhaus|spamcop|netcraft|phishlabs|apwg)\b|feedback-report|arf report`)
	reportWords  = regexp.MustCompile(`(?i)abuse|phish|spoof|impersonat|scam|fraud|malware|virus|ransomware|trojan|botnet|ddos|brute[- ]?force|attack|hack(ed|ing)|compromis|spam(ming|mer|med)?\b|unsolicited|takedown|take[- ]down|take it down|remove (this|the)|suspend|shut ?down|infring|trademark|copyright|dmca|counterfeit|illegal|unlawful|unauthori[sz]ed|violat|terms of (service|use)|acceptable use|complain|report(ing|ed)?\b|harass|threat|extort|stalk|csam|child (sexual|abuse|exploitation)|exploit|fake (site|website|page|shop|store|login)|credential|subpoena|court order|warrant|law enforcement|legal (process|request|notice)|police|investigation|preservation (request|letter)|records request|gdpr|data (subject|protection|privacy) request|privacy request|compliance|regulator|whois|registrant|registrar|domain (name )?dispute|udrp|cease and desist|(please|kindly|pls) (remove|delete|take|block|stop|shut|disable|suspend|look into|check)|this (site|domain|website|page|url|link|email|address) (is|was|has)|fake|bogus|fraudulent`)
	defangSign   = regexp.MustCompile(`(?i)hxxps?|\[\.\]|\(\.\)|\[dot\]|\[@\]|\[:\]`)
)

// CheckJunk reads a message's headers and text. text should be the new part
// of the message (without quoted replies) plus its subject.
func CheckJunk(raw []byte, text string, strict bool) JunkCheck {
	var out JunkCheck
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out
	}
	h := msg.Header
	subject := h.Get("Subject")
	if dec, err := new(mime.WordDecoder).DecodeHeader(subject); err == nil {
		subject = dec
	}
	all := subject + "\n" + text
	ct, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	// Abuse feedback reports (ARF) are reports by definition.
	if ct == "multipart/report" && strings.EqualFold(params["report-type"], "feedback-report") {
		out.Report = true
		return out
	}
	// Reporters defang what they report, so a defanged link marks a report.
	out.Report = reportWords.MatchString(all) || defangSign.MatchString(all)

	auto := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted")))
	switch {
	case auto == "auto-replied" || h.Get("X-Autoreply") != "" || h.Get("X-Autorespond") != "" ||
		strings.Contains(strings.ToLower(h.Get("X-Auto-Response-Suppress")), "oof") && autoReplySubject.MatchString(subject) ||
		autoReplySubject.MatchString(subject):
		// Out-of-office and other automatic replies are never reports.
		out.Junk, out.Reason, out.Hard = true, "an automatic reply", true
		return out
	}

	spam := ""
	switch {
	case strings.EqualFold(strings.TrimSpace(h.Get("X-Spam-Flag")), "yes"):
		spam = "X-Spam-Flag"
	case strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("X-Spam-Status"))), "yes"):
		spam = "X-Spam-Status"
	case strings.EqualFold(strings.TrimSpace(h.Get("X-Spam")), "yes"):
		spam = "X-Spam"
	case strings.Contains(strings.ToLower(h.Get("X-Barracuda-Spam-Status")), "yes"):
		spam = "Barracuda"
	}
	if scl, err := strconv.Atoi(strings.TrimSpace(h.Get("X-MS-Exchange-Organization-SCL"))); err == nil && scl >= 5 {
		spam = "Microsoft spam confidence " + strconv.Itoa(scl)
	}
	if f := strings.ToUpper(h.Get("X-Forefront-Antispam-Report")); strings.Contains(f, "SFV:SPM") || strings.Contains(f, "SFV:BLK") {
		spam = "Microsoft spam verdict"
	}

	bulk := ""
	prec := strings.ToLower(strings.TrimSpace(h.Get("Precedence")))
	switch {
	case h.Get("List-Unsubscribe") != "":
		bulk = "it has an unsubscribe header"
	case h.Get("List-Id") != "":
		bulk = "it was sent to a mailing list"
	case prec == "bulk" || prec == "list" || prec == "junk":
		bulk = "it's marked as bulk mail"
	case h.Get("X-Mailchimp-Campaign") != "" || h.Get("X-MC-User") != "" || h.Get("X-Campaign") != "" || h.Get("X-CampaignID") != "" ||
		h.Get("X-SFMC-Stack") != "" || h.Get("X-Marketo-ID") != "" || h.Get("X-HubSpot-MSG-ID") != "" || h.Get("X-Mailgun-Tag") != "" ||
		h.Get("X-SG-EID") != "" && h.Get("X-Campaign-ID") != "":
		bulk = "it was sent by a bulk-mail service"
	case unsubscribeText.MatchString(text) && marketingWords.MatchString(all):
		bulk = "it reads like marketing"
	}

	strong := strongReport.MatchString(all)
	if strong {
		out.Report = true
	}
	// Newsletters (security ones included) are full of words like "attack"
	// and "threat", so mailing-list mail needs wording only a report uses.
	if bulk != "" && !strong {
		out.Junk, out.Reason, out.Hard = true, "it's a newsletter or marketing mail: "+bulk, true
		return out
	}
	// Otherwise mail that reads like a report is kept even when a filter
	// disliked it: reports carry phishing links and spam samples.
	if out.Report {
		return out
	}
	switch {
	case spam != "":
		out.Junk, out.Reason, out.Hard = true, "the mail server marked it as spam ("+spam+")", true
	case marketingWords.MatchString(all):
		out.Junk, out.Reason = true, "it reads like a sales or marketing pitch"
	case strict:
		out.Junk, out.Reason = true, "it doesn't read like a report: no abuse, complaint or legal wording"
	}
	return out
}
