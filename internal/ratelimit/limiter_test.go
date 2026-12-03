package ratelimit

import (
	"testing"
	"time"
)

func TestBurstAndRefill(t *testing.T) {
	now := time.Now()
	l := New(Config{PerMinute: 60, Burst: 2}, WithClock(func() time.Time { return now }))

	if d := l.Allow("a"); !d.Allowed || d.Remaining != 1 || d.Limit != 2 {
		t.Fatalf("first request: %+v", d)
	}
	if d := l.Allow("a"); !d.Allowed || d.Remaining != 0 {
		t.Fatalf("second request: %+v", d)
	}
	d := l.Allow("a")
	if d.Allowed || d.Remaining != 0 {
		t.Fatalf("third request should be denied: %+v", d)
	}
	if d.RetryAfter < time.Second || d.RetryAfter > 2*time.Second {
		t.Fatalf("unexpected retry after %v", d.RetryAfter)
	}

	now = now.Add(time.Second)
	if d := l.Allow("a"); !d.Allowed {
		t.Fatalf("token should have refilled: %+v", d)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	now := time.Now()
	l := New(Config{PerMinute: 60, Burst: 1}, WithClock(func() time.Time { return now }))
	if !l.Allow("a").Allowed {
		t.Fatal("a should be allowed")
	}
	if l.Allow("a").Allowed {
		t.Fatal("a should be exhausted")
	}
	if !l.Allow("b").Allowed {
		t.Fatal("b must have its own bucket")
	}
}

func TestBurstIsCapped(t *testing.T) {
	now := time.Now()
	l := New(Config{PerMinute: 6000, Burst: 2}, WithClock(func() time.Time { return now }))
	now = now.Add(time.Hour) // many tokens would have accrued, capped at burst
	if !l.Allow("a").Allowed || !l.Allow("a").Allowed {
		t.Fatal("burst tokens should be available")
	}
	if l.Allow("a").Allowed {
		t.Fatal("bucket must not exceed burst")
	}
}

func TestIdleBucketsSwept(t *testing.T) {
	now := time.Now()
	l := New(Config{PerMinute: 60, Burst: 1}, WithClock(func() time.Time { return now }))
	l.Allow("old")
	if l.Len() != 1 {
		t.Fatalf("expected 1 bucket, got %d", l.Len())
	}
	now = now.Add(11 * time.Minute)
	l.Allow("new")
	if l.Len() != 1 {
		t.Fatalf("idle bucket should have been swept, got %d buckets", l.Len())
	}
}

func TestZeroConfigFailsClosedButUsable(t *testing.T) {
	now := time.Now()
	l := New(Config{}, WithClock(func() time.Time { return now }))
	if d := l.Allow("x"); !d.Allowed || d.Limit != 1 {
		t.Fatalf("expected a single-token bucket, got %+v", d)
	}
	if l.Allow("x").Allowed {
		t.Fatal("bucket should be exhausted")
	}
}
