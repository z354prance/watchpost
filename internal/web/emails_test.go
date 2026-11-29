package web

import "testing"

func TestNormSubject(t *testing.T) {
	for in, want := range map[string]string{"RE: Fwd: Re[2]:  Abuse report (WP-1)": "abuse report (wp-1)", "AW: hello": "hello", "Report": "report"} {
		if got := normSubject(in); got != want {
			t.Errorf("normSubject(%q) = %q", in, got)
		}
	}
}

func TestSplitQuoted(t *testing.T) {
	f, q := splitQuoted("Thanks!\n\nOn Sun, Nov 29, 2026 at 9:15 AM Jerry <j@x.com> wrote:\n> hi")
	if f != "Thanks!" || q == "" {
		t.Fatalf("%q / %q", f, q)
	}
	f, q = splitQuoted("Done.\n\n-----Original Message-----\nFrom: a")
	if f != "Done." || q == "" {
		t.Fatalf("outlook: %q / %q", f, q)
	}
	f, q = splitQuoted("No quote here.")
	if f != "No quote here." || q != "" {
		t.Fatal("split a plain message")
	}
}

func TestThreadsStatus(t *testing.T) {
	ts := threads([]Email{
		{ID: 1, ThreadID: 1, Direction: "sent", ReplyDue: "2026-12-01", Subject: "A"},
		{ID: 2, ThreadID: 1, Direction: "received", Subject: "Re: A"},
		{ID: 3, ThreadID: 3, Direction: "sent", ReplyDue: "2026-12-05", Subject: "B"},
	})
	if len(ts) != 2 {
		t.Fatal(len(ts))
	}
	for _, th := range ts {
		if th.ID == 1 && (th.Awaiting || len(th.Messages) != 2) {
			t.Error("thread 1 should be replied")
		}
		if th.ID == 3 && !th.Awaiting {
			t.Error("thread 3 should await a reply")
		}
	}
}
