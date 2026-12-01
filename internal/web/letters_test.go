package web

import (
	"strings"
	"testing"
)

func TestLetterBlanks(t *testing.T) {
	l := &Letter{Subject: "Request for Additional Evidence", Body: "Hello,\n\n[Keep one Option line below, remove its marker and delete the other.]\n[Option] No evidence.\nThe site {{case.target}} is hosted via [hosting provider]."}
	got := strings.Join(letterBlanks(l), "|")
	for _, want := range []string{"[Option]", "[hosting provider]", "{{case.target}}"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	l.Body = "Hello,\n\nUnfortunately, you provided no evidence.\nThe site example.com is hosted via Example Hosting."
	if b := letterBlanks(l); len(b) != 0 {
		t.Errorf("finished letter still has blanks: %v", b)
	}
}
