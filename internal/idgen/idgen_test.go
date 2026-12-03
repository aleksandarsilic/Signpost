package idgen

import (
	"testing"
	"time"
)

func TestNewIsValidAndSortable(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	first := New(base)
	second := New(base.Add(time.Second))
	third := New(base.Add(time.Second))

	if len(first) != 26 {
		t.Fatalf("length = %d", len(first))
	}
	if !Valid(first) {
		t.Fatalf("id is not valid: %q", first)
	}
	if !(first < second) {
		t.Fatalf("ids should sort chronologically: %q !< %q", first, second)
	}
	if second == third {
		t.Fatal("random suffix should make concurrent IDs unique")
	}
}

func TestValidRejects(t *testing.T) {
	for _, id := range []string{"", "short", "abcdefghijklmnopqrstuvwxyz", "0123456789ABCDEFGHJKMNPQRS-"} {
		if Valid(id) {
			t.Fatalf("expected invalid: %q", id)
		}
	}
}

func TestUnique(t *testing.T) {
	now := time.Now()
	seen := make(map[string]bool, 1000)
	for i := 0; i < 1000; i++ {
		id := New(now)
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}
