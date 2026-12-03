package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"signpost/internal/api"
	"signpost/internal/config"
	"signpost/internal/idgen"
	"signpost/internal/store"
	"signpost/internal/webhooksig"
)

const (
	testToken    = "test-token-0123456789abcdef"
	stripeSecret = "stripe-secret-0123456789abcdef"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testEnv struct {
	t     *testing.T
	cfg   config.Config
	store *store.Store
	api   *api.Server
	ts    *httptest.Server
	clock *testClock
	http  *http.Client
}

func newTestEnv(t *testing.T, mutate func(*config.Config)) *testEnv {
	t.Helper()
	cfg := config.Default()
	cfg.DBPath = filepath.Join(t.TempDir(), "signpost.db")
	cfg.APITokens = map[string]string{testToken: "tester"}
	cfg.WebhookSecrets = map[string][][]byte{"stripe": {[]byte(stripeSecret)}}
	cfg.PublicBaseURL = "https://sho.rt"
	cfg.LogLevel = slog.LevelError
	cfg.MetricsPublic = true
	cfg.RateAdmin = config.Rate{PerMinute: 100000, Burst: 1000}
	cfg.RateRedirect = config.Rate{PerMinute: 100000, Burst: 1000}
	cfg.RateWebhook = config.Rate{PerMinute: 100000, Burst: 1000}
	if mutate != nil {
		mutate(&cfg)
	}

	st, err := store.Open(t.Context(), cfg.DBPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	clock := newTestClock()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := api.New(api.Options{
		Config: cfg, Store: st, Logger: logger, Now: clock.Now, Version: "test",
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		st.Close()
	})
	return &testEnv{
		t: t, cfg: cfg, store: st, api: srv, ts: ts, clock: clock,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (e *testEnv) doRaw(method, path string, body []byte, headers map[string]string) (*http.Response, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rdr)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	return resp, data, nil
}

func (e *testEnv) req(method, path string, body []byte, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	resp, data, err := e.doRaw(method, path, body, headers)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp, data
}

func (e *testEnv) admin(method, path string, body []byte, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	h := map[string]string{"Authorization": "Bearer " + testToken}
	for k, v := range headers {
		h[k] = v
	}
	return e.req(method, path, body, h)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func decode[T any](t *testing.T, data []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
	return v
}

type problem struct {
	Type      string            `json:"type"`
	Title     string            `json:"title"`
	Status    int               `json:"status"`
	Detail    string            `json:"detail"`
	RequestID string            `json:"request_id"`
	Fields    map[string]string `json:"fields"`
}

type linkBody struct {
	Slug      string     `json:"slug"`
	URL       string     `json:"url"`
	ShortURL  string     `json:"short_url"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedBy string     `json:"created_by"`
	Hits      int64      `json:"hits"`
	LastHitAt *time.Time `json:"last_hit_at"`
	Expired   bool       `json:"expired"`
}

type linksBody struct {
	Links []linkBody `json:"links"`
	Count int        `json:"count"`
}

type webhookBody struct {
	ID        string    `json:"id"`
	Source    string    `json:"source"`
	Type      string    `json:"type"`
	Received  time.Time `json:"received_at"`
	Duplicate bool      `json:"duplicate"`
}

type eventItem struct {
	ID             string `json:"id"`
	Source         string `json:"source"`
	Type           string `json:"type"`
	IdempotencyKey string `json:"idempotency_key"`
	ReceivedAt     string `json:"received_at"`
	RemoteIP       string `json:"remote_ip"`
}

type eventListBody struct {
	Events     []eventItem `json:"events"`
	Count      int         `json:"count"`
	NextCursor *string     `json:"next_cursor"`
}

type eventDetailBody struct {
	eventItem
	Headers            map[string]string `json:"headers"`
	SignatureTimestamp int64             `json:"signature_timestamp"`
	Payload            json.RawMessage   `json:"payload"`
}

func TestHealthLandingAndRequestID(t *testing.T) {
	e := newTestEnv(t, nil)

	resp, body := e.req("GET", "/healthz", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", resp.StatusCode)
	}
	if got := decode[map[string]string](t, body)["status"]; got != "ok" {
		t.Fatalf("health = %q", got)
	}

	resp, body = e.req("GET", "/", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Signpost") {
		t.Fatalf("landing: %d", resp.StatusCode)
	}
	if resp, _ := e.req("GET", "/favicon.ico", nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("favicon status = %d", resp.StatusCode)
	}
	if resp, body := e.req("GET", "/robots.txt", nil, nil); resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Disallow") {
		t.Fatalf("robots: %d", resp.StatusCode)
	}

	const rid = "test-request-id-123"
	resp, _ = e.req("GET", "/healthz", nil, map[string]string{"X-Request-ID": rid})
	if got := resp.Header.Get("X-Request-ID"); got != rid {
		t.Fatalf("request id = %q", got)
	}
	resp, _ = e.req("GET", "/healthz", nil, map[string]string{"X-Request-ID": "bad id"})
	if got := resp.Header.Get("X-Request-ID"); !strings.HasPrefix(got, "req_") {
		t.Fatalf("invalid request id should be regenerated, got %q", got)
	}

	resp, body = e.req("GET", "/readyz", nil, nil)
	if resp.StatusCode != http.StatusOK || decode[map[string]string](t, body)["status"] != "ready" {
		t.Fatalf("readiness failed: %d %s", resp.StatusCode, body)
	}
}

func TestCreateRedirectStatsAndDelete(t *testing.T) {
	e := newTestEnv(t, nil)

	resp, body := e.req("POST", "/api/v1/links", mustJSON(t, map[string]string{"url": "https://example.com"}), nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated create status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/problem+json") {
		t.Fatalf("content type = %q", ct)
	}
	if p := decode[problem](t, body); p.Status != 401 || p.RequestID == "" {
		t.Fatalf("problem = %+v", p)
	}

	resp, body = e.admin("POST", "/api/v1/links", mustJSON(t, map[string]string{
		"url":  "https://example.com/page?x=1",
		"slug": "promo",
	}), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", resp.StatusCode, body)
	}
	created := decode[linkBody](t, body)
	if created.Slug != "promo" || created.ShortURL != "https://sho.rt/promo" || created.CreatedBy != "tester" {
		t.Fatalf("created = %+v", created)
	}
	if created.Hits != 0 || created.Expired || created.ExpiresAt != nil {
		t.Fatalf("unexpected fresh link = %+v", created)
	}
	if loc := resp.Header.Get("Location"); loc != "/api/v1/links/promo" {
		t.Fatalf("Location = %q", loc)
	}

	for i := 0; i < 2; i++ {
		resp, _ = e.req("GET", "/promo", nil, nil)
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("redirect %d status = %d", i, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "https://example.com/page?x=1" {
			t.Fatalf("redirect location = %q", loc)
		}
		if resp.Header.Get("X-Robots-Tag") != "noindex" {
			t.Fatal("redirect should be noindex")
		}
	}

	resp, body = e.admin("GET", "/api/v1/links/promo", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stats status = %d", resp.StatusCode)
	}
	if stats := decode[linkBody](t, body); stats.Hits != 2 || stats.LastHitAt == nil {
		t.Fatalf("stats = %+v", stats)
	}

	resp, body = e.admin("GET", "/api/v1/links", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	if list := decode[linksBody](t, body); list.Count != 1 || len(list.Links) != 1 {
		t.Fatalf("list = %+v", list)
	}

	resp, _ = e.admin("DELETE", "/api/v1/links/promo", nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d", resp.StatusCode)
	}
	if resp, _ = e.admin("DELETE", "/api/v1/links/promo", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete status = %d", resp.StatusCode)
	}
	if resp, _ = e.req("GET", "/promo", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("redirect after delete status = %d", resp.StatusCode)
	}
}

func TestCreateValidation(t *testing.T) {
	e := newTestEnv(t, nil)

	tests := []struct {
		name   string
		body   []byte
		status int
		field  string
	}{
		{"ftp scheme", mustJSON(t, map[string]string{"url": "ftp://example.com/file"}), 422, "url"},
		{"reserved slug", mustJSON(t, map[string]string{"url": "https://example.com", "slug": "metrics"}), 422, "slug"},
		{"bad slug", mustJSON(t, map[string]string{"url": "https://example.com", "slug": "a"}), 422, "slug"},
		{"past expiry", mustJSON(t, map[string]any{
			"url": "https://example.com", "expires_at": e.clock.Now().Add(-time.Minute).Format(time.RFC3339),
		}), 422, "expires_at"},
		{"unknown field", mustJSON(t, map[string]string{"url": "https://example.com", "extra": "x"}), 400, ""},
		{"empty body", []byte{}, 400, ""},
		{"invalid json", []byte(`{"url":`), 400, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := e.admin("POST", "/api/v1/links", tc.body, nil)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d body=%s", resp.StatusCode, body)
			}
			if tc.field != "" {
				p := decode[problem](t, body)
				if _, ok := p.Fields[tc.field]; !ok {
					t.Fatalf("missing field error %q: %+v", tc.field, p)
				}
			}
		})
	}

	first := mustJSON(t, map[string]string{"url": "https://example.com", "slug": "taken"})
	if resp, _ := e.admin("POST", "/api/v1/links", first, nil); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup create = %d", resp.StatusCode)
	}
	second := mustJSON(t, map[string]string{"url": "https://other.example", "slug": "taken"})
	if resp, body := e.admin("POST", "/api/v1/links", second, nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("conflict create = %d %s", resp.StatusCode, body)
	}

	badToken := map[string]string{"Authorization": "Bearer wrong-token-0123456789"}
	if resp, body := e.req("POST", "/api/v1/links", first, badToken); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token = %d", resp.StatusCode)
	} else if !strings.Contains(string(body), "unauthorized") {
		t.Fatalf("unexpected body: %s", body)
	}
}

func TestLinkExpiry(t *testing.T) {
	e := newTestEnv(t, nil)
	expiry := e.clock.Now().Add(time.Minute)
	body := mustJSON(t, map[string]any{
		"url": "https://example.com", "slug": "brief", "expires_at": expiry.Format(time.RFC3339),
	})
	resp, data := e.admin("POST", "/api/v1/links", body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.req("GET", "/brief", nil, nil); resp.StatusCode != http.StatusFound {
		t.Fatalf("live link status = %d", resp.StatusCode)
	}

	e.clock.Advance(2 * time.Minute)

	resp, data = e.req("GET", "/brief", nil, nil)
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("expired status = %d %s", resp.StatusCode, data)
	}
	if p := decode[problem](t, data); p.Status != 410 {
		t.Fatalf("expired problem = %+v", p)
	}
	_, data = e.admin("GET", "/api/v1/links/brief", nil, nil)
	if stats := decode[linkBody](t, data); !stats.Expired {
		t.Fatalf("stats should mark expired: %+v", stats)
	}
}

func TestIdempotencyKeys(t *testing.T) {
	e := newTestEnv(t, nil)
	body := mustJSON(t, map[string]string{"url": "https://example.com/idem", "slug": "idem"})
	headers := map[string]string{"Idempotency-Key": "create-idem-1"}

	resp, firstBody := e.admin("POST", "/api/v1/links", body, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first create = %d %s", resp.StatusCode, firstBody)
	}
	if resp.Header.Get("Idempotency-Replayed") != "" {
		t.Fatal("first request must not be marked replayed")
	}
	first := decode[linkBody](t, firstBody)

	resp, replayBody := e.admin("POST", "/api/v1/links", body, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("replay status = %d %s", resp.StatusCode, replayBody)
	}
	if resp.Header.Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay must be marked")
	}
	if loc := resp.Header.Get("Location"); loc != "/api/v1/links/idem" {
		t.Fatalf("replay Location = %q", loc)
	}
	if replay := decode[linkBody](t, replayBody); replay.Slug != first.Slug {
		t.Fatalf("replay slug = %q, want %q", replay.Slug, first.Slug)
	}

	_, listBody := e.admin("GET", "/api/v1/links", nil, nil)
	if list := decode[linksBody](t, listBody); list.Count != 1 {
		t.Fatalf("idempotent replay created extra rows: %+v", list)
	}

	other := mustJSON(t, map[string]string{"url": "https://example.com/other", "slug": "other"})
	resp, conflictBody := e.admin("POST", "/api/v1/links", other, headers)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("conflict status = %d %s", resp.StatusCode, conflictBody)
	}
	if p := decode[problem](t, conflictBody); p.Title != "idempotency conflict" {
		t.Fatalf("conflict problem = %+v", p)
	}

	resp, _ = e.admin("POST", "/api/v1/links", body, map[string]string{"Idempotency-Key": "has spaces"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid key status = %d", resp.StatusCode)
	}

	// Concurrent duplicates must all converge on one created resource.
	const workers = 8
	concurrentBody := mustJSON(t, map[string]string{"url": "https://example.com/race"})
	concurrentHeaders := map[string]string{"Idempotency-Key": "create-race-1"}
	results := make(chan struct {
		status int
		slug   string
		err    error
	}, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := map[string]string{
				"Authorization":   "Bearer " + testToken,
				"Idempotency-Key": concurrentHeaders["Idempotency-Key"],
			}
			resp, data, err := e.doRaw("POST", "/api/v1/links", concurrentBody, h)
			if err != nil {
				results <- struct {
					status int
					slug   string
					err    error
				}{err: err}
				return
			}
			var lb linkBody
			_ = json.Unmarshal(data, &lb)
			results <- struct {
				status int
				slug   string
				err    error
			}{status: resp.StatusCode, slug: lb.Slug}
		}()
	}
	wg.Wait()
	close(results)

	slugs := map[string]bool{}
	for res := range results {
		if res.err != nil {
			t.Fatalf("concurrent request: %v", res.err)
		}
		if res.status != http.StatusCreated {
			t.Fatalf("concurrent request status = %d", res.status)
		}
		slugs[res.slug] = true
	}
	if len(slugs) != 1 {
		t.Fatalf("concurrent requests produced %d slugs: %v", len(slugs), slugs)
	}
	_, listBody = e.admin("GET", "/api/v1/links", nil, nil)
	if list := decode[linksBody](t, listBody); list.Count != 2 {
		t.Fatalf("concurrent idempotency created extra rows: %+v", list)
	}
}

func TestRateLimiting(t *testing.T) {
	e := newTestEnv(t, func(cfg *config.Config) {
		cfg.RateAdmin = config.Rate{PerMinute: 1, Burst: 1}
		cfg.RateRedirect = config.Rate{PerMinute: 1, Burst: 1}
		cfg.RateWebhook = config.Rate{PerMinute: 1, Burst: 1}
	})

	body := mustJSON(t, map[string]string{"url": "https://example.com/one"})
	resp, _ := e.admin("POST", "/api/v1/links", body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first admin request = %d", resp.StatusCode)
	}
	if resp.Header.Get("X-RateLimit-Limit") != "1" {
		t.Fatalf("limit header = %q", resp.Header.Get("X-RateLimit-Limit"))
	}
	resp, data := e.admin("POST", "/api/v1/links", mustJSON(t, map[string]string{"url": "https://example.com/two"}), nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second admin request = %d %s", resp.StatusCode, data)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("429 must include Retry-After")
	}

	if resp, _ := e.req("GET", "/missing", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("first redirect request = %d", resp.StatusCode)
	}
	if resp, _ := e.req("GET", "/missing", nil, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second redirect request = %d", resp.StatusCode)
	}

	signedBody := []byte(`{"type":"ping"}`)
	ts := e.clock.Now().Unix()
	headers := map[string]string{"X-Signpost-Signature": webhooksig.Sign([]byte(stripeSecret), ts, signedBody)}
	if resp, data := e.req("POST", "/webhooks/stripe", signedBody, headers); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first webhook = %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.req("POST", "/webhooks/stripe", signedBody, headers); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second webhook = %d", resp.StatusCode)
	}
}

func TestWebhookFlow(t *testing.T) {
	e := newTestEnv(t, nil)
	payload := []byte(`{"type":"invoice.paid","data":{"id":"in_123","amount":4200}}`)
	ts := e.clock.Now().Unix()
	signature := webhooksig.Sign([]byte(stripeSecret), ts, payload)
	headers := map[string]string{
		"X-Signpost-Signature": signature,
		"Idempotency-Key":      "delivery-1",
	}

	resp, body := e.req("POST", "/webhooks/stripe", payload, headers)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("webhook status = %d %s", resp.StatusCode, body)
	}
	accepted := decode[webhookBody](t, body)
	if accepted.Source != "stripe" || accepted.Type != "invoice.paid" || accepted.Duplicate {
		t.Fatalf("accepted = %+v", accepted)
	}
	if !idgen.Valid(accepted.ID) {
		t.Fatalf("invalid event id %q", accepted.ID)
	}
	if loc := resp.Header.Get("Location"); loc != "/api/v1/events/"+accepted.ID {
		t.Fatalf("Location = %q", loc)
	}

	resp, body = e.req("POST", "/webhooks/stripe", payload, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("duplicate status = %d %s", resp.StatusCode, body)
	}
	duplicate := decode[webhookBody](t, body)
	if !duplicate.Duplicate || duplicate.ID != accepted.ID {
		t.Fatalf("duplicate = %+v", duplicate)
	}
	if !duplicate.Received.Equal(accepted.Received) {
		t.Fatalf("duplicate received_at = %s, want %s", duplicate.Received, accepted.Received)
	}

	_, listBody := e.admin("GET", "/api/v1/events", nil, nil)
	list := decode[eventListBody](t, listBody)
	if list.Count != 1 || len(list.Events) != 1 {
		t.Fatalf("event list = %+v", list)
	}
	var rawList struct {
		Events []map[string]json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(listBody, &rawList); err != nil {
		t.Fatalf("decode raw list: %v", err)
	}
	if _, ok := rawList.Events[0]["payload"]; ok {
		t.Fatal("list responses should omit payloads")
	}

	_, detailBody := e.admin("GET", "/api/v1/events/"+accepted.ID, nil, nil)
	detail := decode[eventDetailBody](t, detailBody)
	if detail.Source != "stripe" || detail.IdempotencyKey != "delivery-1" || detail.SignatureTimestamp != ts {
		t.Fatalf("detail = %+v", detail)
	}
	var parsed map[string]any
	if err := json.Unmarshal(detail.Payload, &parsed); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if parsed["type"] != "invoice.paid" {
		t.Fatalf("payload = %v", parsed)
	}
	if detail.Headers["Content-Type"] != "application/json" {
		t.Fatalf("stored headers = %+v", detail.Headers)
	}

	if resp, _ := e.req("POST", "/webhooks/stripe", payload, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing signature = %d", resp.StatusCode)
	}
	tampered := map[string]string{"X-Signpost-Signature": signature}
	if resp, _ := e.req("POST", "/webhooks/stripe", []byte(`{"type":"tampered"}`), tampered); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered signature = %d", resp.StatusCode)
	}
	staleTS := e.clock.Now().Add(-10 * time.Minute).Unix()
	stale := map[string]string{"X-Signpost-Signature": webhooksig.Sign([]byte(stripeSecret), staleTS, payload)}
	if resp, _ := e.req("POST", "/webhooks/stripe", payload, stale); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale signature = %d", resp.StatusCode)
	}
	if resp, _ := e.req("POST", "/webhooks/unconfigured", payload, nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured source = %d", resp.StatusCode)
	}

	invalidJSON := []byte(`{"broken":`)
	headers["Idempotency-Key"] = "delivery-2"
	headers["X-Signpost-Signature"] = webhooksig.Sign([]byte(stripeSecret), ts, invalidJSON)
	if resp, _ := e.req("POST", "/webhooks/stripe", invalidJSON, headers); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid JSON = %d", resp.StatusCode)
	}

	// X-Event-ID is used as a dedupe key when Idempotency-Key is absent.
	evtHeaders := map[string]string{
		"X-Signpost-Signature": signature,
		"X-Event-ID":           "evt_987",
	}
	if resp, _ := e.req("POST", "/webhooks/stripe", payload, evtHeaders); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("X-Event-ID first = %d", resp.StatusCode)
	}
	resp, body = e.req("POST", "/webhooks/stripe", payload, evtHeaders)
	if resp.StatusCode != http.StatusOK || !decode[webhookBody](t, body).Duplicate {
		t.Fatalf("X-Event-ID duplicate = %d", resp.StatusCode)
	}

	_, listBody = e.admin("GET", "/api/v1/events?source=stripe&limit=1", nil, nil)
	list = decode[eventListBody](t, listBody)
	if list.Count != 1 || list.NextCursor == nil {
		t.Fatalf("paginated list = %+v", list)
	}
	if resp, _ := e.admin("GET", "/api/v1/events/not-an-id", nil, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad event id = %d", resp.StatusCode)
	}
	if resp, _ := e.admin("GET", "/api/v1/events?before=bad", nil, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad cursor = %d", resp.StatusCode)
	}
}

func TestMetricsExposition(t *testing.T) {
	e := newTestEnv(t, nil)
	e.req("GET", "/healthz", nil, nil)
	e.admin("POST", "/api/v1/links", mustJSON(t, map[string]string{"url": "https://example.com"}), nil)

	resp, body := e.req("GET", "/metrics", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("metrics content type = %q", ct)
	}
	text := string(body)
	for _, want := range []string{
		`signpost_http_requests_total{method="GET",route="GET /healthz",status="200"}`,
		`signpost_http_request_duration_seconds_bucket{method="GET",route="GET /healthz",le=`,
		`signpost_links_created_total{result="ok"}`,
		`signpost_links 1`,
		`signpost_events 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q\n%s", want, text)
		}
	}
}

func TestPrivateMetrics(t *testing.T) {
	e := newTestEnv(t, func(cfg *config.Config) { cfg.MetricsPublic = false })
	if resp, _ := e.req("GET", "/metrics", nil, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("private metrics status = %d", resp.StatusCode)
	}
	resp, body := e.admin("GET", "/metrics", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "signpost_http_requests_total") {
		t.Fatalf("authenticated metrics = %d", resp.StatusCode)
	}
}

func TestRoutingErrorsAndBodyLimit(t *testing.T) {
	e := newTestEnv(t, func(cfg *config.Config) { cfg.MaxBodyBytes = 1024 })

	resp, body := e.req("PUT", "/healthz", nil, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /healthz = %d", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); !strings.Contains(allow, "GET") {
		t.Fatalf("Allow = %q", allow)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "problem+json") {
		t.Fatalf("405 content type = %q", ct)
	}

	if resp, _ := e.req("GET", "/api/v1/nope", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API route = %d", resp.StatusCode)
	}
	if resp, _ := e.req("POST", "/nope", nil, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /nope = %d", resp.StatusCode)
	}

	longURL := "https://example.com/" + strings.Repeat("a", 2000)
	resp, body = e.admin("POST", "/api/v1/links", mustJSON(t, map[string]string{"url": longURL}), nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized create = %d %s", resp.StatusCode, body)
	}

	oversizedWebhook := []byte(`{"data":"` + strings.Repeat("x", 2000) + `"}`)
	ts := e.clock.Now().Unix()
	headers := map[string]string{"X-Signpost-Signature": webhooksig.Sign([]byte(stripeSecret), ts, oversizedWebhook)}
	resp, _ = e.req("POST", "/webhooks/stripe", oversizedWebhook, headers)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized webhook = %d", resp.StatusCode)
	}
}

func TestEventListPagination(t *testing.T) {
	e := newTestEnv(t, nil)
	for i := 0; i < 3; i++ {
		payload := []byte(fmt.Sprintf(`{"type":"demo","i":%d}`, i))
		ts := e.clock.Now().Unix()
		headers := map[string]string{
			"X-Signpost-Signature": webhooksig.Sign([]byte(stripeSecret), ts, payload),
			"Idempotency-Key":      fmt.Sprintf("page-%d", i),
		}
		if resp, body := e.req("POST", "/webhooks/stripe", payload, headers); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("seed webhook %d = %d %s", i, resp.StatusCode, body)
		}
		e.clock.Advance(time.Second)
	}

	_, body := e.admin("GET", "/api/v1/events?limit=2", nil, nil)
	page1 := decode[eventListBody](t, body)
	if page1.Count != 2 || page1.NextCursor == nil {
		t.Fatalf("page1 = %+v", page1)
	}
	_, body = e.admin("GET", "/api/v1/events?limit=2&before="+*page1.NextCursor, nil, nil)
	page2 := decode[eventListBody](t, body)
	if page2.Count != 1 || page2.NextCursor != nil {
		t.Fatalf("page2 = %+v", page2)
	}
	if page2.Events[0].ID == page1.Events[0].ID || page2.Events[0].ID == page1.Events[1].ID {
		t.Fatal("pagination repeated an event")
	}
}
