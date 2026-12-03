package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"signpost/internal/idgen"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "dir with spaces")
	st, err := Open(context.Background(), filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestLinkLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Millisecond)

	expires := now.Add(time.Hour)
	link := Link{Slug: "promo", URL: "https://example.com", CreatedAt: now, ExpiresAt: &expires, CreatedBy: "tester"}
	if err := st.CreateLink(ctx, link); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := st.CreateLink(ctx, link); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate create: %v", err)
	}

	got, err := st.GetLink(ctx, "promo")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.URL != link.URL || got.CreatedBy != "tester" || got.Hits != 0 {
		t.Fatalf("unexpected link: %+v", got)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("expiry = %v", got.ExpiresAt)
	}

	url, err := st.HitLink(ctx, "promo", now)
	if err != nil || url != link.URL {
		t.Fatalf("hit: %q %v", url, err)
	}
	if _, err := st.HitLink(ctx, "promo", now.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired hit: %v", err)
	}
	if _, err := st.HitLink(ctx, "missing", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing hit: %v", err)
	}

	got, err = st.GetLink(ctx, "promo")
	if err != nil {
		t.Fatalf("get after hit: %v", err)
	}
	if got.Hits != 1 || got.LastHitAt == nil {
		t.Fatalf("hit counters not updated: %+v", got)
	}

	if links, err := st.ListLinks(ctx, 10); err != nil || len(links) != 1 {
		t.Fatalf("list: %v %v", links, err)
	}
	if n, err := st.CountLinks(ctx); err != nil || n != 1 {
		t.Fatalf("count: %d %v", n, err)
	}

	if err := st.DeleteLink(ctx, "promo"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := st.DeleteLink(ctx, "promo"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestEventsDedupeAndPagination(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Millisecond)

	ids := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		id := idgen.New(now.Add(time.Duration(i) * time.Second))
		ids = append(ids, id)
		ev := Event{
			ID: id, Source: "stripe", Type: "invoice.paid",
			Payload: []byte(`{"i":` + string(rune('0'+i)) + `}`), Headers: map[string]string{"Content-Type": "application/json"},
			ReceivedAt: now.Add(time.Duration(i) * time.Second), RemoteIP: "192.0.2.1",
		}
		if _, dup, err := st.InsertEvent(ctx, ev); err != nil || dup {
			t.Fatalf("insert: dup=%v err=%v", dup, err)
		}
	}

	dupe := Event{
		ID: idgen.New(now), Source: "stripe", IdempotencyKey: "evt-1",
		Payload: []byte(`{"a":1}`), Headers: map[string]string{}, ReceivedAt: now,
	}
	first, dup, err := st.InsertEvent(ctx, dupe)
	if err != nil || dup {
		t.Fatalf("first idempotent insert: dup=%v err=%v", dup, err)
	}
	dupe.ID = idgen.New(now.Add(time.Second))
	dupe.Payload = []byte(`{"a":2}`)
	second, dup, err := st.InsertEvent(ctx, dupe)
	if err != nil || !dup {
		t.Fatalf("second idempotent insert: dup=%v err=%v", dup, err)
	}
	if second.ID != first.ID || string(second.Payload) != `{"a":1}` {
		t.Fatalf("dedupe returned wrong event: %+v", second)
	}

	page1, more, err := st.ListEvents(ctx, "stripe", "", 2)
	if err != nil || len(page1) != 2 || !more {
		t.Fatalf("page1: len=%d more=%v err=%v", len(page1), more, err)
	}
	if page1[0].ID != ids[4] || page1[1].ID != ids[3] {
		t.Fatalf("unexpected order: %+v", page1)
	}
	page2, more, err := st.ListEvents(ctx, "stripe", page1[len(page1)-1].ID, 2)
	if err != nil || len(page2) != 2 || !more {
		t.Fatalf("page2: len=%d more=%v err=%v", len(page2), more, err)
	}
	if page2[0].ID != ids[2] || page2[1].ID != ids[1] {
		t.Fatalf("unexpected page2 order: %+v", page2)
	}
	page3, more, err := st.ListEvents(ctx, "stripe", page2[len(page2)-1].ID, 2)
	if err != nil || len(page3) != 2 || more { // event from dedupe + ids[0]
		t.Fatalf("page3: len=%d more=%v err=%v", len(page3), more, err)
	}

	got, err := st.GetEvent(ctx, first.ID)
	if err != nil || got.Source != "stripe" {
		t.Fatalf("get event: %+v %v", got, err)
	}
	if n, err := st.CountEvents(ctx); err != nil || n != 6 {
		t.Fatalf("count events: %d %v", n, err)
	}

	if _, _, err := st.ListEvents(ctx, "other", "", 10); err != nil {
		t.Fatalf("source filter: %v", err)
	}
}

func TestIdempotencyLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Millisecond)

	rec, created, err := st.BeginIdem(ctx, "scope", "key", "fp1", now)
	if err != nil || !created || rec.State != "in_progress" {
		t.Fatalf("begin: created=%v rec=%+v err=%v", created, rec, err)
	}
	rec, created, err = st.BeginIdem(ctx, "scope", "key", "fp1", now)
	if err != nil || created || rec.State != "in_progress" {
		t.Fatalf("second begin: created=%v rec=%+v err=%v", created, rec, err)
	}

	headers := map[string][]string{"Content-Type": {"application/json"}}
	if err := st.CompleteIdem(ctx, "scope", "key", 201, headers, []byte(`{"ok":true}`), now); err != nil {
		t.Fatalf("complete: %v", err)
	}
	rec, created, err = st.BeginIdem(ctx, "scope", "key", "fp1", now)
	if err != nil || created || !rec.IdemCompleted() {
		t.Fatalf("completed begin: created=%v rec=%+v err=%v", created, rec, err)
	}
	if rec.Status != 201 || string(rec.Body) != `{"ok":true}` || len(rec.Headers["Content-Type"]) != 1 {
		t.Fatalf("stored response not intact: %+v", rec)
	}

	// A different fingerprint is returned as-is; the HTTP layer rejects it.
	rec, _, err = st.BeginIdem(ctx, "scope", "key", "fp2", now)
	if err != nil || rec.Fingerprint != "fp1" {
		t.Fatalf("conflict lookup: %+v %v", rec, err)
	}

	// Aborted keys are claimable again.
	if _, created, err = st.BeginIdem(ctx, "scope", "aborted", "fp", now); err != nil || !created {
		t.Fatalf("begin aborted: %v %v", created, err)
	}
	if err := st.AbortIdem(ctx, "scope", "aborted"); err != nil {
		t.Fatalf("abort: %v", err)
	}
	if _, created, err = st.BeginIdem(ctx, "scope", "aborted", "fp", now); err != nil || !created {
		t.Fatalf("reclaim aborted: %v %v", created, err)
	}

	// A stale in-progress record is taken over.
	if _, created, err = st.BeginIdem(ctx, "scope", "stale", "fp", now.Add(-3*time.Minute)); err != nil || !created {
		t.Fatalf("begin stale: %v %v", created, err)
	}
	rec, created, err = st.BeginIdem(ctx, "scope", "stale", "fp", now)
	if err != nil || !created {
		t.Fatalf("takeover stale: created=%v rec=%+v err=%v", created, rec, err)
	}

	if err := st.CompleteIdem(ctx, "scope", "stale", 200, nil, nil, now); err != nil {
		t.Fatalf("complete stale: %v", err)
	}
	n, err := st.PurgeIdempotency(ctx, now.Add(time.Minute), now.Add(-time.Minute))
	if err != nil || n < 1 {
		t.Fatalf("purge: n=%d err=%v", n, err)
	}
}
