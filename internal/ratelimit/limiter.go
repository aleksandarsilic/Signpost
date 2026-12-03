// Package ratelimit implements an in-process, keyed token-bucket limiter.
//
// Each key gets an independent bucket. Buckets are created full (so a client
// may burst up to Burst requests immediately) and refill continuously at
// PerMinute/60 tokens per second. Idle buckets are swept lazily, so the
// limiter needs no background goroutine and callers do not need to Close it.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// Config describes a single bucket policy.
type Config struct {
	PerMinute float64
	Burst     int
}

// Decision is the outcome of an Allow call.
type Decision struct {
	Allowed    bool
	Limit      int
	Remaining  int
	RetryAfter time.Duration
	ResetAfter time.Duration
}

type bucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

// Limiter is safe for concurrent use.
type Limiter struct {
	rate   float64 // tokens per second
	burst  float64
	now    func() time.Time
	mu     sync.Mutex
	bucket map[string]*bucket
	sweep  time.Time
}

// Option customizes a Limiter, primarily for tests.
type Option func(*Limiter)

// WithClock replaces the clock used for refill calculations.
func WithClock(now func() time.Time) Option {
	return func(l *Limiter) { l.now = now }
}

// New creates a limiter. A non-positive rate or burst is clamped to 1 so a
// misconfiguration fails closed (allowed) rather than panicking.
func New(cfg Config, opts ...Option) *Limiter {
	rate := cfg.PerMinute / 60
	if rate <= 0 {
		rate = 1.0 / 60.0
	}
	burst := cfg.Burst
	if burst < 1 {
		burst = 1
	}
	l := &Limiter{
		rate:   rate,
		burst:  float64(burst),
		now:    time.Now,
		bucket: make(map[string]*bucket),
		sweep:  time.Now(),
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Allow consumes one token from key's bucket if one is available.
func (l *Limiter) Allow(key string) Decision {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweep(now)

	b, ok := l.bucket[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.bucket[key] = b
	}

	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}
	b.lastSeen = now

	d := Decision{Limit: int(l.burst)}
	if b.tokens >= 1 {
		b.tokens--
		d.Allowed = true
		d.Remaining = int(math.Floor(b.tokens))
	} else {
		d.RetryAfter = time.Duration(math.Ceil((1-b.tokens)/l.rate)) * time.Second
	}
	d.ResetAfter = time.Duration(math.Ceil((l.burst-b.tokens)/l.rate)) * time.Second
	return d
}

func (l *Limiter) maybeSweep(now time.Time) {
	if now.Sub(l.sweep) < time.Minute {
		return
	}
	l.sweep = now
	for k, b := range l.bucket {
		if now.Sub(b.lastSeen) > 10*time.Minute {
			delete(l.bucket, k)
		}
	}
}

// Len reports the number of tracked buckets (used by tests and diagnostics).
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.bucket)
}
