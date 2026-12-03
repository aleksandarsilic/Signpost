// Package idgen produces short, lexicographically sortable identifiers.
//
// IDs are ULID-shaped: a 48-bit millisecond timestamp followed by 80 bits of
// randomness, encoded in Crockford base32 (26 characters, uppercase). Because
// the timestamp is the most significant part, sorting IDs as strings sorts them
// by creation time, which lets the event log use an ID as a pagination cursor.
package idgen

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
	"time"
)

const encodedLen = 26

var encoding = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// New returns a new ID for the given instant.
func New(t time.Time) string {
	var raw [16]byte

	ms := uint64(t.UnixMilli())
	for i := 5; i >= 0; i-- {
		raw[i] = byte(ms)
		ms >>= 8
	}
	if _, err := rand.Read(raw[6:]); err != nil {
		// crypto/rand failures are unrecoverable in practice; panic rather than
		// silently produce colliding IDs.
		panic("idgen: crypto/rand failed: " + err.Error())
	}
	return encoding.EncodeToString(raw[:])
}

// Valid reports whether id looks like an ID produced by New.
func Valid(id string) bool {
	if len(id) != encodedLen || id != strings.ToUpper(id) {
		return false
	}
	_, err := encoding.DecodeString(id)
	return err == nil
}
