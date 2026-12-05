package web

import (
	"regexp"
	"strings"
	"time"
)

// ICANN Compliance notices. ICANN escalates unanswered complaints in rounds
// (1st, 2nd, 3rd notice, then a notice of breach), each with a reply-by date
// that matters. A notice is recognised by its sender (icann.org) and its
// wording; the reply-by date is read from the email when it states one,
// otherwise it comes from Admin → Intake & triage.

var (
	icannRoundRe = regexp.MustCompile(`(?i)\b(1st|first|2nd|second|3rd|third|final)\s+(?:compliance\s+)?notice\b`)
	icannBreach  = regexp.MustCompile(`(?i)\bnotice of breach\b`)
	icannInquiry = regexp.MustCompile(`(?i)\b(inquiry|enquiry)\b`)
	icannByRe    = regexp.MustCompile(`(?i)(?:respond|response|reply|replies|provide|submit|send|received)[^.\n]{0,60}?\b(?:by|no later than|before|on or before)\s+(?:[A-Za-z]+,?\s+)?([0-9]{1,2}\s+[A-Za-z]+,?\s+[0-9]{4}|[A-Za-z]+\s+[0-9]{1,2},?\s+[0-9]{4}|[0-9]{4}-[0-9]{2}-[0-9]{2})`)
)

func isICANN(addr string) bool {
	_, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	return ok && (dom == "icann.org" || strings.HasSuffix(dom, ".icann.org"))
}

// icannNotice reads the round and reply-by date of an ICANN Compliance email.
// round: 1-3 for numbered notices, 4 for a notice of breach, 0 otherwise.
func icannNotice(subject, text string, now time.Time) (round int, replyBy string) {
	all := subject + "\n" + text
	switch {
	case icannBreach.MatchString(all):
		round = 4
	default:
		if m := icannRoundRe.FindStringSubmatch(subject); m != nil {
			round = icannRoundNum(m[1])
		} else if m := icannRoundRe.FindStringSubmatch(text); m != nil {
			round = icannRoundNum(m[1])
		}
	}
	today := now.Truncate(24 * time.Hour)
	for _, m := range icannByRe.FindAllStringSubmatch(text, 5) {
		if d, ok := parseLooseDate(m[1]); ok && !d.Before(today.AddDate(0, 0, -1)) && d.Before(today.AddDate(0, 0, 90)) {
			return round, d.Format("2006-01-02")
		}
	}
	return round, ""
}

func icannRoundNum(s string) int {
	switch strings.ToLower(s) {
	case "1st", "first":
		return 1
	case "2nd", "second":
		return 2
	}
	return 3
}

// icannRoundName is how a round is labelled.
func icannRoundName(round int) string {
	switch round {
	case 1:
		return "1st notice"
	case 2:
		return "2nd notice"
	case 3:
		return "3rd notice"
	case 4:
		return "notice of breach"
	}
	return "notice"
}

func parseLooseDate(s string) (time.Time, bool) {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, ",", " ")), " ")
	for _, layout := range []string{"2 January 2006", "January 2 2006", "2 Jan 2006", "Jan 2 2006", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// isTrusted says whether a sender is on the trusted-reporter list: full
// addresses, or domains (with or without @), one per line.
func isTrusted(list, addr string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	_, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return false
	}
	for _, l := range strings.Split(list, "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		l = strings.TrimPrefix(l, "@")
		if l == addr || l == dom || strings.HasSuffix(dom, "."+l) {
			return true
		}
	}
	return false
}
