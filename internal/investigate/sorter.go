package investigate

import (
	"bytes"
	"math"
	"net/mail"
	"regexp"
	"strings"
)

// The sorter is a small learning filter (naive Bayes, like a spam filter)
// that learns which incoming mail your team treats as reports and which as
// junk. It works on a message's words and a few telltale headers, never
// leaves the app, and decides in microseconds.

var sorterWord = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}'_-]{1,24}`)

// SorterFeatures lists the features of a message: the distinct words of its
// subject and new text, the sender's domain, and header and link signs.
func SorterFeatures(raw []byte, subject, fresh string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(f string) {
		if f != "" && !seen[f] && len(out) < 400 {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, w := range sorterWord.FindAllString(strings.ToLower(subject), 40) {
		add("s:" + w)
	}
	text := strings.ToLower(fresh)
	if len(text) > 20000 {
		text = text[:20000]
	}
	for _, w := range sorterWord.FindAllString(text, 2000) {
		if len([]rune(w)) >= 3 {
			add("w:" + w)
		}
	}
	if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		h := msg.Header
		if a, err := mail.ParseAddress(h.Get("From")); err == nil {
			if _, d, ok := strings.Cut(strings.ToLower(a.Address), "@"); ok {
				add("from:" + d)
				add("fromreg:" + RegisteredDomain(d))
			}
		}
		for _, k := range []string{"List-Unsubscribe", "List-Id", "Auto-Submitted", "X-Spam-Flag", "X-Mailer", "Thread-Index", "In-Reply-To"} {
			if h.Get(k) != "" {
				add("h:" + strings.ToLower(k))
			}
		}
		if p := strings.ToLower(strings.TrimSpace(h.Get("Precedence"))); p != "" {
			add("prec:" + p)
		}
		if strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "multipart/report") {
			add("h:report")
		}
	}
	if defangSign.MatchString(subject + fresh) {
		add("x:defanged")
	}
	n := len(urlInText.FindAllString(fresh, 50))
	switch {
	case n == 0:
		add("x:nolinks")
	case n < 4:
		add("x:fewlinks")
	default:
		add("x:manylinks")
	}
	return out
}

// SorterModel holds what the sorter has learned: how often each feature
// appeared in reports and in junk, weighted by how sure each lesson was.
type SorterModel struct {
	Docs   [2]float64 // [report, junk]
	Counts [2]map[string]float64
	Totals [2]float64
}

const (
	SortReport = 0
	SortJunk   = 1
)

// NewSorterModel starts an empty model.
func NewSorterModel() *SorterModel {
	return &SorterModel{Counts: [2]map[string]float64{{}, {}}}
}

// Learn adds one labelled example.
func (m *SorterModel) Learn(label int, features []string, weight float64) {
	m.Docs[label] += weight
	for _, f := range features {
		m.Counts[label][f] += weight
		m.Totals[label] += weight
	}
}

// Ready says whether the sorter has seen enough of both kinds to be trusted.
func (m *SorterModel) Ready() bool { return m.Docs[SortReport] >= 15 && m.Docs[SortJunk] >= 15 }

// PJunk is the probability a message with these features is junk.
func (m *SorterModel) PJunk(features []string) float64 {
	vocab := float64(len(m.Counts[0]) + len(m.Counts[1]) + 1)
	var logp [2]float64
	for c := 0; c < 2; c++ {
		// Priors are evened out so a lopsided history doesn't decide alone.
		logp[c] = math.Log(0.5)
		for _, f := range features {
			logp[c] += math.Log((m.Counts[c][f] + 1) / (m.Totals[c] + vocab))
		}
	}
	d := logp[SortReport] - logp[SortJunk]
	if d > 50 {
		return 0
	}
	if d < -50 {
		return 1
	}
	return 1 / (1 + math.Exp(d))
}
