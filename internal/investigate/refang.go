package investigate

import (
	"regexp"
	"strings"
)

// Defanged indicators are written so they can't be clicked or resolved by
// accident: example[.]com, example(.)com, example[dot]com, hxxps[:]//…,
// user[@]example[.]com. Refang turns them back into the real value so
// they can be looked up. It changes nothing else.
var (
	refangDot    = regexp.MustCompile(`(?i)\s*(?:\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\\\.)\s*`)
	refangAt     = regexp.MustCompile(`(?i)\s*(?:\[\s*@\s*\]|\(\s*@\s*\)|\{\s*@\s*\}|\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*`)
	refangColon  = regexp.MustCompile(`(?i)\[\s*:\s*\]|\(\s*:\s*\)|\[\s*://\s*\]`)
	refangSlash  = regexp.MustCompile(`\[\s*/\s*\]`)
	refangScheme = regexp.MustCompile(`(?i)^(?:hxxp|hxp|h\[tt\]p|h\*\*p|meow)(s?)([:\[])`)
)

// Refang undoes common defanging in an indicator.
func Refang(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	s = refangScheme.ReplaceAllString(s, "http$1$2")
	s = refangColon.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Contains(m, "//") {
			return "://"
		}
		return ":"
	})
	s = refangSlash.ReplaceAllString(s, "/")
	s = refangDot.ReplaceAllString(s, ".")
	s = refangAt.ReplaceAllString(s, "@")
	return s
}
