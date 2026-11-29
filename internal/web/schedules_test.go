package web

import (
	"testing"
	"time"
)

func TestNextRunDailyAndWeekly(t *testing.T) {
	chi, _ := time.LoadLocation("America/Chicago")
	after := time.Date(2026, 11, 29, 10, 0, 0, 0, chi) // Sunday 10:00
	n, ok := nextRun("daily", "09:00", -1, chi, after)
	if !ok || !n.Equal(time.Date(2026, 11, 30, 9, 0, 0, 0, chi)) {
		t.Fatalf("daily past today's slot: %v", n)
	}
	n, _ = nextRun("daily", "11:30", -1, chi, after)
	if !n.Equal(time.Date(2026, 11, 29, 11, 30, 0, 0, chi)) {
		t.Fatalf("daily later today: %v", n)
	}
	n, _ = nextRun("weekly", "09:00", 0, chi, after) // Sunday, already passed today
	if !n.Equal(time.Date(2026, 12, 6, 9, 0, 0, 0, chi)) {
		t.Fatalf("weekly next Sunday: %v", n)
	}
	n, _ = nextRun("weekly", "09:00", 3, chi, after) // Wednesday
	if !n.Equal(time.Date(2026, 12, 2, 9, 0, 0, 0, chi)) {
		t.Fatalf("weekly Wednesday: %v", n)
	}
	if _, ok := nextRun("daily", "nope", -1, chi, after); ok {
		t.Fatal("bad time accepted")
	}
}

func TestNextRunKeepsLocalTimeAcrossDST(t *testing.T) {
	chi, _ := time.LoadLocation("America/Chicago")
	// DST ends Sunday Nov 1, 2026 in the US.
	before := time.Date(2026, 10, 31, 12, 0, 0, 0, chi)
	n, _ := nextRun("daily", "09:00", -1, chi, before)
	if h, m, _ := n.In(chi).Clock(); h != 9 || m != 0 || n.In(chi).Day() != 1 {
		t.Fatalf("expected 09:00 local on Nov 1, got %v", n.In(chi))
	}
	if n.UTC().Hour() != 15 {
		t.Fatalf("expected 15:00 UTC after DST ends, got %v", n.UTC())
	}
}

func TestScheduleDescribe(t *testing.T) {
	if got := (Schedule{Frequency: "weekly", TimeOfDay: "14:05", Weekday: 1}).Describe(); got != "Every Monday at 2:05 PM" {
		t.Fatal(got)
	}
	if got := (Schedule{Kinds: []string{"dns", "network"}}).KindNames(); got != "DNS, network context" {
		t.Fatal(got)
	}
}
