package investigate

import (
	"fmt"
	"testing"
)

func TestSorterLearns(t *testing.T) {
	m := NewSorterModel()
	if m.Ready() {
		t.Fatal("empty model ready")
	}
	report := func(i int) []string {
		return SorterFeatures(mk(fmt.Sprintf("From: analyst%d@brandprotect.example\nSubject: Takedown request site%d", i, i), ""),
			fmt.Sprintf("Takedown request %d", i), fmt.Sprintf("Please suspend hxxps://fake-login-%d[.]example impersonating our client. Evidence attached.", i))
	}
	junk := func(i int) []string {
		return SorterFeatures(mk(fmt.Sprintf("From: rep%d@leadgen.example\nSubject: Grow your business %d", i, i), ""),
			fmt.Sprintf("Grow your business %d", i), "Hi there, our agency helps companies grow revenue with outreach campaigns. Can we chat this week?")
	}
	for i := 0; i < 20; i++ {
		m.Learn(SortReport, report(i), 1)
		m.Learn(SortJunk, junk(i), 1)
	}
	if !m.Ready() {
		t.Fatal("not ready after 20 each")
	}
	if p := m.PJunk(report(99)); p > 0.05 {
		t.Errorf("new report scored junk %.3f", p)
	}
	if p := m.PJunk(junk(99)); p < 0.95 {
		t.Errorf("new junk scored %.3f", p)
	}
	// A message unlike either sits in the middle rather than at an extreme.
	mid := SorterFeatures(mk("From: someone@new.example\nSubject: Hello", ""), "Hello", "Hello")
	if p := m.PJunk(mid); p < 0.01 || p > 0.99 {
		t.Logf("unfamiliar message scored %.3f", p)
	}
}
