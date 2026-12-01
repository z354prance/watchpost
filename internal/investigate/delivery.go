package investigate

import (
	"bytes"
	"mime"
	"net/mail"
	"regexp"
	"strings"
)

// DeliveryNotice says whether a message is an automatic notice from a mail
// delivery system (a bounce, delay or delivery report) rather than mail from a
// person, and which Message-IDs it refers to: its own In-Reply-To and
// References, plus the Message-ID of the original message it quotes.
type DeliveryNotice struct {
	IsNotice bool
	Reason   string
	About    []string
}

var (
	daemonLocal   = regexp.MustCompile(`(?i)^(mailer-daemon|mail-daemon|postmaster|mailerdaemon|bounces?|mail-delivery|maildelivery)([+-].*)?$`)
	daemonName    = regexp.MustCompile(`(?i)mail delivery (system|subsystem|service)|mailer[- ]daemon|postmaster|microsoft outlook`)
	noticeSubject = regexp.MustCompile(`(?i)^(undeliver(able|ed)|delivery (status notification|failure|has failed|delayed|incomplete)|returned mail|mail delivery failed|failure notice|message (not delivered|delivery failure)|non[- ]?delivery|delivery report)`)
	embeddedMsgID = regexp.MustCompile(`(?im)^message-id:\s*(<[^>\s]+>)`)
)

// CheckDeliveryNotice reads the headers (and quoted original) of raw mail.
func CheckDeliveryNotice(raw []byte) DeliveryNotice {
	var out DeliveryNotice
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out
	}
	h := msg.Header
	ct, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	from, _ := mail.ParseAddress(h.Get("From"))
	local, name := "", ""
	if from != nil {
		if at := strings.LastIndex(from.Address, "@"); at > 0 {
			local = from.Address[:at]
		}
		name = from.Name
	} else if f := strings.TrimSpace(h.Get("From")); f != "" {
		name = f
		if at := strings.LastIndex(f, "@"); at > 0 {
			local = strings.TrimLeft(f[:at], "<\" ")
		}
	}
	subject := strings.TrimSpace(h.Get("Subject"))
	auto := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted")))
	switch {
	case ct == "multipart/report" && strings.EqualFold(params["report-type"], "delivery-status"):
		out.IsNotice, out.Reason = true, "a delivery status report"
	case h.Get("X-Failed-Recipients") != "":
		out.IsNotice, out.Reason = true, "a delivery failure report"
	case daemonLocal.MatchString(local):
		out.IsNotice, out.Reason = true, "from "+strings.ToLower(local)
	case daemonName.MatchString(name) && (noticeSubject.MatchString(subject) || strings.HasPrefix(auto, "auto-")):
		out.IsNotice, out.Reason = true, "from "+name
	case strings.HasPrefix(auto, "auto-") && noticeSubject.MatchString(subject):
		out.IsNotice, out.Reason = true, "an automatic delivery notice"
	}
	if !out.IsNotice {
		return out
	}
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			out.About = append(out.About, id)
		}
	}
	add(h.Get("In-Reply-To"))
	for _, r := range strings.Fields(h.Get("References")) {
		add(r)
	}
	own := strings.TrimSpace(h.Get("Message-Id"))
	// The quoted original (message/rfc822 or text/rfc822-headers part).
	body := raw
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		body = raw[i:]
	} else if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		body = raw[i:]
	}
	if len(body) > 2<<20 {
		body = body[:2<<20]
	}
	for _, m := range embeddedMsgID.FindAllSubmatch(body, 20) {
		if id := string(m[1]); id != own {
			add(id)
		}
	}
	return out
}
