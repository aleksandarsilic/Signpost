// Package webhooksig implements timestamped HMAC-SHA256 webhook signatures.
//
// Wire format:
//
//	X-Signpost-Signature: t=<unix-seconds>,v1=<hex hmac>[,v1=<hex hmac>...]
//
// The signed payload is the literal bytes of:
//
//	<unix-seconds> "." <raw request body>
//
// Multiple v1 signatures are accepted to allow secret rotation. A signature is
// only valid within the configured tolerance of the current time, which bounds
// replay attacks; idempotency keys are the second line of defence.
package webhooksig

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Verification failures. Callers should return a generic 401 to clients while
// using Reason for metrics and logs.
var (
	ErrMissingHeader = errors.New("signature header is missing")
	ErrMalformed     = errors.New("signature header is malformed")
	ErrExpired       = errors.New("signature timestamp is outside the tolerance window")
	ErrNoSecrets     = errors.New("no webhook secret is configured")
	ErrMismatch      = errors.New("signature does not match")
)

// Reason maps an error to a bounded label value for metrics.
func Reason(err error) string {
	switch {
	case errors.Is(err, ErrMissingHeader):
		return "missing"
	case errors.Is(err, ErrMalformed):
		return "malformed"
	case errors.Is(err, ErrExpired):
		return "expired"
	case errors.Is(err, ErrNoSecrets):
		return "unconfigured"
	case errors.Is(err, ErrMismatch):
		return "mismatch"
	default:
		return "error"
	}
}

type header struct {
	timestamp  int64
	signatures [][]byte
}

// Verifier validates signatures against a set of secrets.
type Verifier struct {
	tolerance time.Duration
	now       func() time.Time
}

// Option customizes a Verifier.
type Option func(*Verifier)

// WithClock replaces the clock, primarily for tests.
func WithClock(now func() time.Time) Option {
	return func(v *Verifier) { v.now = now }
}

// NewVerifier creates a verifier with the given timestamp tolerance.
func NewVerifier(tolerance time.Duration, opts ...Option) *Verifier {
	if tolerance <= 0 {
		tolerance = 5 * time.Minute
	}
	v := &Verifier{tolerance: tolerance, now: time.Now}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

// Verify checks header against body using any of secrets. It returns the
// signature timestamp on success.
func (v *Verifier) Verify(body []byte, headerValue string, secrets [][]byte) (int64, error) {
	if strings.TrimSpace(headerValue) == "" {
		return 0, ErrMissingHeader
	}
	h, err := parseHeader(headerValue)
	if err != nil {
		return 0, err
	}
	if len(secrets) == 0 {
		return 0, ErrNoSecrets
	}
	if math.Abs(float64(v.now().Unix()-h.timestamp)) > v.tolerance.Seconds() {
		return 0, ErrExpired
	}

	payload := strconv.FormatInt(h.timestamp, 10) + "." + string(body)
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte(payload))
		expected := mac.Sum(nil)
		for _, got := range h.signatures {
			if hmac.Equal(expected, got) {
				return h.timestamp, nil
			}
		}
	}
	return 0, ErrMismatch
}

func parseHeader(value string) (header, error) {
	var h header
	seenTimestamp := false
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			return header{}, ErrMalformed
		}
		switch strings.TrimSpace(k) {
		case "t":
			if seenTimestamp {
				return header{}, ErrMalformed
			}
			ts, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
			if err != nil || ts <= 0 {
				return header{}, ErrMalformed
			}
			h.timestamp = ts
			seenTimestamp = true
		case "v1":
			sig, err := hex.DecodeString(strings.TrimSpace(val))
			if err != nil || len(sig) != sha256.Size {
				return header{}, ErrMalformed
			}
			h.signatures = append(h.signatures, sig)
		default:
			// Ignore unknown fields for forward compatibility.
		}
	}
	if !seenTimestamp || len(h.signatures) == 0 {
		return header{}, ErrMalformed
	}
	return h, nil
}

// Sign generates the value of X-Signpost-Signature for a body. It is useful for
// tests and example clients.
func Sign(secret []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "%d.%s", timestamp, body)
	return fmt.Sprintf("t=%d,v1=%s", timestamp, hex.EncodeToString(mac.Sum(nil)))
}
