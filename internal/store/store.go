// Package store persists links, webhook events and idempotency records in
// SQLite. It uses the pure-Go modernc.org/sqlite driver so the binary remains
// CGO-free and easy to deploy.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrExpired  = errors.New("expired")
)

// Link is a short link and its aggregate hit counters.
type Link struct {
	Slug      string
	URL       string
	CreatedAt time.Time
	ExpiresAt *time.Time
	CreatedBy string
	Hits      int64
	LastHitAt *time.Time
}

// Expired reports whether the link has expired at now.
func (l Link) Expired(now time.Time) bool {
	return l.ExpiresAt != nil && !l.ExpiresAt.After(now)
}

// Event is a stored webhook payload.
type Event struct {
	ID                 string
	Source             string
	Type               string
	IdempotencyKey     string
	Payload            []byte
	Headers            map[string]string
	SignatureTimestamp int64
	ReceivedAt         time.Time
	RemoteIP           string
}

// IdemRecord is a stored idempotent response, either in progress or complete.
type IdemRecord struct {
	Scope       string
	Key         string
	Fingerprint string
	State       string // "in_progress" or "completed"
	Status      int
	Headers     map[string][]string
	Body        []byte
	CreatedAt   time.Time
	CompletedAt *time.Time
}

// IdemCompleted reports whether the record holds a final response.
func (r *IdemRecord) IdemCompleted() bool { return r.State == "completed" }

// Store owns the SQLite connection pool.
type Store struct {
	db *sql.DB
}

// Open opens (and migrates) the database at path. ":memory:" is supported for
// short-lived tests.
func Open(ctx context.Context, path string) (*Store, error) {
	var dsn string
	if path == ":memory:" {
		dsn = "file::memory:?cache=shared&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	} else {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve database path: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
		q := url.Values{}
		q.Add("_pragma", "busy_timeout(5000)")
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "synchronous(NORMAL)")
		q.Add("_pragma", "foreign_keys(1)")
		escaped := (&url.URL{Path: filepath.ToSlash(abs)}).EscapedPath()
		dsn = "file:" + escaped + "?" + q.Encode()
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if path == ":memory:" {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(8)
	}
	db.SetMaxIdleConns(4)

	s := &Store{db: db}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS links (
			slug TEXT PRIMARY KEY,
			url TEXT NOT NULL,
			created_at_ms INTEGER NOT NULL,
			expires_at_ms INTEGER,
			created_by TEXT NOT NULL,
			hits INTEGER NOT NULL DEFAULT 0,
			last_hit_at_ms INTEGER
		) WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_links_created ON links(created_at_ms DESC)`,
		`CREATE TABLE IF NOT EXISTS events (
			id TEXT PRIMARY KEY,
			source TEXT NOT NULL,
			event_type TEXT NOT NULL DEFAULT '',
			idem_key TEXT NOT NULL DEFAULT '',
			payload BLOB NOT NULL,
			headers TEXT NOT NULL DEFAULT '{}',
			signature_ts INTEGER NOT NULL DEFAULT 0,
			received_at_ms INTEGER NOT NULL,
			remote_ip TEXT NOT NULL DEFAULT ''
		) WITHOUT ROWID`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_events_source_idem
			ON events(source, idem_key) WHERE idem_key <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_events_id ON events(id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_events_source_id ON events(source, id DESC)`,
		`CREATE TABLE IF NOT EXISTS idempotency (
			scope TEXT NOT NULL,
			key TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			state TEXT NOT NULL,
			status INTEGER NOT NULL DEFAULT 0,
			headers TEXT NOT NULL DEFAULT '{}',
			body BLOB,
			created_at_ms INTEGER NOT NULL,
			completed_at_ms INTEGER,
			PRIMARY KEY (scope, key)
		) WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_idem_created ON idempotency(created_at_ms)`,
		`PRAGMA user_version = 1`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate database: %w", err)
		}
	}
	return nil
}

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close closes the pool.
func (s *Store) Close() error { return s.db.Close() }

// CreateLink inserts a link, returning ErrConflict if the slug is taken.
func (s *Store) CreateLink(ctx context.Context, l Link) error {
	var expires any
	if l.ExpiresAt != nil {
		expires = l.ExpiresAt.UnixMilli()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO links (slug, url, created_at_ms, expires_at_ms, created_by)
		 VALUES (?, ?, ?, ?, ?)`,
		l.Slug, l.URL, l.CreatedAt.UnixMilli(), expires, l.CreatedBy)
	if err != nil {
		return fmt.Errorf("insert link: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("insert link: %w", err)
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}

func scanLink(row interface{ Scan(...any) error }) (Link, error) {
	var (
		l         Link
		createdMS int64
		expiresMS sql.NullInt64
		lastHitMS sql.NullInt64
	)
	if err := row.Scan(&l.Slug, &l.URL, &createdMS, &expiresMS, &l.CreatedBy, &l.Hits, &lastHitMS); err != nil {
		return Link{}, err
	}
	l.CreatedAt = time.UnixMilli(createdMS).UTC()
	if expiresMS.Valid {
		t := time.UnixMilli(expiresMS.Int64).UTC()
		l.ExpiresAt = &t
	}
	if lastHitMS.Valid {
		t := time.UnixMilli(lastHitMS.Int64).UTC()
		l.LastHitAt = &t
	}
	return l, nil
}

const linkColumns = `slug, url, created_at_ms, expires_at_ms, created_by, hits, last_hit_at_ms`

// GetLink fetches a link by slug.
func (s *Store) GetLink(ctx context.Context, slug string) (Link, error) {
	l, err := scanLink(s.db.QueryRowContext(ctx, `SELECT `+linkColumns+` FROM links WHERE slug = ?`, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, ErrNotFound
	}
	if err != nil {
		return Link{}, fmt.Errorf("get link: %w", err)
	}
	return l, nil
}

// HitLink atomically increments a live link's hit counter and returns its URL.
// It distinguishes unknown slugs from expired links.
func (s *Store) HitLink(ctx context.Context, slug string, now time.Time) (string, error) {
	ms := now.UnixMilli()
	var target string
	err := s.db.QueryRowContext(ctx,
		`UPDATE links
		    SET hits = hits + 1, last_hit_at_ms = ?
		  WHERE slug = ? AND (expires_at_ms IS NULL OR expires_at_ms > ?)
		  RETURNING url`,
		ms, slug, ms).Scan(&target)
	if err == nil {
		return target, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("record hit: %w", err)
	}
	var expires sql.NullInt64
	err = s.db.QueryRowContext(ctx, `SELECT expires_at_ms FROM links WHERE slug = ?`, slug).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("record hit: %w", err)
	}
	if expires.Valid && expires.Int64 <= ms {
		return "", ErrExpired
	}
	// The row vanished or changed underneath us; treat it as unknown.
	return "", ErrNotFound
}

// DeleteLink removes a link.
func (s *Store) DeleteLink(ctx context.Context, slug string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM links WHERE slug = ?`, slug)
	if err != nil {
		return fmt.Errorf("delete link: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete link: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListLinks returns the newest links first.
func (s *Store) ListLinks(ctx context.Context, limit int) ([]Link, error) {
	if limit < 1 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+linkColumns+` FROM links ORDER BY created_at_ms DESC, slug DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	defer rows.Close()

	var out []Link
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, fmt.Errorf("list links: %w", err)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CountLinks returns the number of stored links.
func (s *Store) CountLinks(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM links`).Scan(&n)
	return n, err
}

// InsertEvent stores an event. If an event with the same (source, idempotency
// key) exists, it returns that existing event and duplicate=true.
func (s *Store) InsertEvent(ctx context.Context, e Event) (Event, bool, error) {
	headers, err := json.Marshal(e.Headers)
	if err != nil {
		return Event{}, false, fmt.Errorf("encode event headers: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO events (id, source, event_type, idem_key, payload, headers, signature_ts, received_at_ms, remote_ip)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT DO NOTHING`,
		e.ID, e.Source, e.Type, e.IdempotencyKey, e.Payload, string(headers),
		e.SignatureTimestamp, e.ReceivedAt.UnixMilli(), e.RemoteIP)
	if err != nil {
		return Event{}, false, fmt.Errorf("insert event: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Event{}, false, fmt.Errorf("insert event: %w", err)
	}
	if n == 1 {
		return e, false, nil
	}
	if e.IdempotencyKey == "" {
		return Event{}, false, fmt.Errorf("insert event: primary key collision")
	}
	existing, err := s.getEventByKey(ctx, e.Source, e.IdempotencyKey)
	if err != nil {
		return Event{}, false, err
	}
	return existing, true, nil
}

const eventColumns = `id, source, event_type, idem_key, payload, headers, signature_ts, received_at_ms, remote_ip`

type eventScanner interface{ Scan(...any) error }

func scanEvent(row eventScanner) (Event, error) {
	var (
		e          Event
		headers    string
		receivedMS int64
	)
	if err := row.Scan(&e.ID, &e.Source, &e.Type, &e.IdempotencyKey, &e.Payload,
		&headers, &e.SignatureTimestamp, &receivedMS, &e.RemoteIP); err != nil {
		return Event{}, err
	}
	e.ReceivedAt = time.UnixMilli(receivedMS).UTC()
	e.Headers = map[string]string{}
	if headers != "" {
		if err := json.Unmarshal([]byte(headers), &e.Headers); err != nil {
			return Event{}, fmt.Errorf("decode event headers: %w", err)
		}
	}
	return e, nil
}

func (s *Store) getEventByKey(ctx context.Context, source, key string) (Event, error) {
	e, err := scanEvent(s.db.QueryRowContext(ctx,
		`SELECT `+eventColumns+` FROM events WHERE source = ? AND idem_key = ?`, source, key))
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	if err != nil {
		return Event{}, fmt.Errorf("get event: %w", err)
	}
	return e, nil
}

// GetEvent fetches a single event including its payload.
func (s *Store) GetEvent(ctx context.Context, id string) (Event, error) {
	e, err := scanEvent(s.db.QueryRowContext(ctx,
		`SELECT `+eventColumns+` FROM events WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	if err != nil {
		return Event{}, fmt.Errorf("get event: %w", err)
	}
	return e, nil
}

// ListEvents returns events newest first, optionally filtered by source and
// paginated with an exclusive before ID cursor (ID ordering is chronological).
func (s *Store) ListEvents(ctx context.Context, source, beforeID string, limit int) ([]Event, bool, error) {
	if limit < 1 {
		limit = 50
	}
	var (
		where []string
		args  []any
	)
	if source != "" {
		where = append(where, "source = ?")
		args = append(args, source)
	}
	if beforeID != "" {
		where = append(where, "id < ?")
		args = append(args, beforeID)
	}
	q := `SELECT ` + eventColumns + ` FROM events`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	// Fetch one extra row to report whether another page exists.
	args = append(args, limit+1)
	q += ` ORDER BY id DESC LIMIT ?`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, false, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, false, fmt.Errorf("list events: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("list events: %w", err)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// CountEvents returns the number of stored events.
func (s *Store) CountEvents(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&n)
	return n, err
}

// BeginIdem atomically claims (scope, key) for processing. If another request
// already owns the key, it returns the existing record with created=false.
// Stale in-progress records (for example after a crash) are taken over.
func (s *Store) BeginIdem(ctx context.Context, scope, key, fingerprint string, now time.Time) (*IdemRecord, bool, error) {
	created, err := s.insertIdem(ctx, scope, key, fingerprint, now)
	if err != nil || created {
		return &IdemRecord{
			Scope: scope, Key: key, Fingerprint: fingerprint, State: "in_progress",
			CreatedAt: now, Headers: map[string][]string{},
		}, created, err
	}

	rec, err := s.GetIdem(ctx, scope, key)
	if err != nil {
		return nil, false, err
	}
	const staleAfter = 2 * time.Minute
	if rec.State == "in_progress" && now.Sub(rec.CreatedAt) > staleAfter {
		res, err := s.db.ExecContext(ctx,
			`DELETE FROM idempotency WHERE scope = ? AND key = ? AND state = 'in_progress' AND created_at_ms = ?`,
			scope, key, rec.CreatedAt.UnixMilli())
		if err != nil {
			return nil, false, fmt.Errorf("reclaim idempotency key: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			created, err = s.insertIdem(ctx, scope, key, fingerprint, now)
			if err != nil {
				return nil, false, err
			}
			if created {
				return &IdemRecord{
					Scope: scope, Key: key, Fingerprint: fingerprint, State: "in_progress",
					CreatedAt: now, Headers: map[string][]string{},
				}, true, nil
			}
			rec, err = s.GetIdem(ctx, scope, key)
			if err != nil {
				return nil, false, err
			}
		}
	}
	return rec, false, nil
}

func (s *Store) insertIdem(ctx context.Context, scope, key, fingerprint string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO idempotency (scope, key, fingerprint, state, created_at_ms)
		 VALUES (?, ?, ?, 'in_progress', ?)`,
		scope, key, fingerprint, now.UnixMilli())
	if err != nil {
		return false, fmt.Errorf("begin idempotency key: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("begin idempotency key: %w", err)
	}
	return n == 1, nil
}

// GetIdem fetches an idempotency record.
func (s *Store) GetIdem(ctx context.Context, scope, key string) (*IdemRecord, error) {
	var (
		r           IdemRecord
		headers     string
		createdMS   int64
		completedMS sql.NullInt64
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT scope, key, fingerprint, state, status, headers, body, created_at_ms, completed_at_ms
		   FROM idempotency WHERE scope = ? AND key = ?`, scope, key).
		Scan(&r.Scope, &r.Key, &r.Fingerprint, &r.State, &r.Status, &headers, &r.Body, &createdMS, &completedMS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get idempotency key: %w", err)
	}
	r.CreatedAt = time.UnixMilli(createdMS).UTC()
	if completedMS.Valid {
		t := time.UnixMilli(completedMS.Int64).UTC()
		r.CompletedAt = &t
	}
	r.Headers = map[string][]string{}
	if headers != "" {
		if err := json.Unmarshal([]byte(headers), &r.Headers); err != nil {
			return nil, fmt.Errorf("decode idempotency headers: %w", err)
		}
	}
	return &r, nil
}

// CompleteIdem stores the final response for a claimed key.
func (s *Store) CompleteIdem(ctx context.Context, scope, key string, status int, headers map[string][]string, body []byte, now time.Time) error {
	raw, err := json.Marshal(headers)
	if err != nil {
		return fmt.Errorf("encode idempotency headers: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE idempotency
		    SET state = 'completed', status = ?, headers = ?, body = ?, completed_at_ms = ?
		  WHERE scope = ? AND key = ? AND state = 'in_progress'`,
		status, string(raw), body, now.UnixMilli(), scope, key)
	if err != nil {
		return fmt.Errorf("complete idempotency key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AbortIdem removes an in-progress record so the client can retry.
func (s *Store) AbortIdem(ctx context.Context, scope, key string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM idempotency WHERE scope = ? AND key = ? AND state = 'in_progress'`, scope, key)
	if err != nil {
		return fmt.Errorf("abort idempotency key: %w", err)
	}
	return nil
}

// PurgeIdempotency removes completed records older than completedBefore and
// abandoned in-progress records older than inProgressBefore.
func (s *Store) PurgeIdempotency(ctx context.Context, completedBefore, inProgressBefore time.Time) (int64, error) {
	res1, err := s.db.ExecContext(ctx,
		`DELETE FROM idempotency
		  WHERE state = 'completed' AND COALESCE(completed_at_ms, created_at_ms) < ?`,
		completedBefore.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("purge idempotency: %w", err)
	}
	n1, _ := res1.RowsAffected()
	res2, err := s.db.ExecContext(ctx,
		`DELETE FROM idempotency WHERE state = 'in_progress' AND created_at_ms < ?`,
		inProgressBefore.UnixMilli())
	if err != nil {
		return n1, fmt.Errorf("purge idempotency: %w", err)
	}
	n2, _ := res2.RowsAffected()
	return n1 + n2, nil
}
