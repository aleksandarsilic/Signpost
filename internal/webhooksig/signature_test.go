package webhooksig

import (
	"errors"
	"testing"
	"time"
)

func TestVerifyValidSignature(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	secret := []byte("super-secret-value-123")
	body := []byte(`{"type":"invoice.paid"}`)
	v := NewVerifier(5*time.Minute, WithClock(func() time.Time { return now }))

	header := Sign(secret, now.Unix(), body)
	ts, err := v.Verify(body, header, [][]byte{secret})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ts != now.Unix() {
		t.Fatalf("timestamp = %d", ts)
	}
}

func TestVerifySupportsSecretRotation(t *testing.T) {
	now := time.Now()
	oldSecret := []byte("old-secret-000000000")
	newSecret := []byte("new-secret-111111111")
	body := []byte(`{"ok":true}`)
	header := Sign(newSecret, now.Unix(), body)
	v := NewVerifier(5*time.Minute, WithClock(func() time.Time { return now }))

	if _, err := v.Verify(body, header, [][]byte{oldSecret, newSecret}); err != nil {
		t.Fatalf("new secret should verify during rotation: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	now := time.Now()
	secret := []byte("super-secret-value-123")
	body := []byte(`{"ok":true}`)
	v := NewVerifier(5*time.Minute, WithClock(func() time.Time { return now }))
	valid := Sign(secret, now.Unix(), body)

	tests := []struct {
		name    string
		header  string
		body    []byte
		secrets [][]byte
		want    error
	}{
		{"missing", "", body, [][]byte{secret}, ErrMissingHeader},
		{"garbage", "not-a-signature", body, [][]byte{secret}, ErrMalformed},
		{"no timestamp", "v1=" + valid[len("t=1,v1="):], body, [][]byte{secret}, ErrMalformed},
		{"no signature", "t=" + "1", body, [][]byte{secret}, ErrMalformed},
		{"bad hex", "t=" + "1" + ",v1=zz", body, [][]byte{secret}, ErrMalformed},
		{"wrong secret", valid, body, [][]byte{[]byte("another-secret-99999")}, ErrMismatch},
		{"tampered body", valid, []byte(`{"ok":false}`), [][]byte{secret}, ErrMismatch},
		{"no secrets", valid, body, nil, ErrNoSecrets},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(tc.body, tc.header, tc.secrets)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyTimestampWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	secret := []byte("super-secret-value-123")
	body := []byte(`{"ok":true}`)
	v := NewVerifier(5*time.Minute, WithClock(func() time.Time { return now }))

	valid := func(ts int64) error {
		_, err := v.Verify(body, Sign(secret, ts, body), [][]byte{secret})
		return err
	}
	if err := valid(now.Add(-5 * time.Minute).Unix()); err != nil {
		t.Fatalf("exact tolerance should pass: %v", err)
	}
	if err := valid(now.Add(-6 * time.Minute).Unix()); !errors.Is(err, ErrExpired) {
		t.Fatalf("stale signature: %v", err)
	}
	if err := valid(now.Add(6 * time.Minute).Unix()); !errors.Is(err, ErrExpired) {
		t.Fatalf("future signature: %v", err)
	}
}

func TestReason(t *testing.T) {
	cases := map[error]string{
		ErrMissingHeader: "missing",
		ErrMalformed:     "malformed",
		ErrExpired:       "expired",
		ErrNoSecrets:     "unconfigured",
		ErrMismatch:      "mismatch",
		errors.New("x"):  "error",
	}
	for err, want := range cases {
		if got := Reason(err); got != want {
			t.Fatalf("Reason(%v) = %q, want %q", err, got, want)
		}
	}
}
