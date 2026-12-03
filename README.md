# Signpost

A compact Go service that combines a **URL shortener** with a **signed webhook event log** behind one hardened request pipeline: token-bucket rate limiting, HMAC-SHA256 signature verification, durable idempotency keys, structured JSON logs, and Prometheus metrics.

It is intentionally small enough to read end-to-end, but the operational edges are treated seriously: bounded request bodies and metric labels, constant-time credential checks, timestamped signatures with rotation, replay-safe idempotency, graceful shutdown, and SQLite WAL persistence.

```
                         ┌──────────────────────────────────────────────┐
  client ──────────────▶ │ request ID → logs/metrics/recovery → headers │
                         │ → body cap → router                          │
                         └───────┬───────────────┬──────────────┬───────┘
                                 │               │              │
                          GET /{slug}     /api/v1/*      /webhooks/{source}
                                 │               │              │
                          per-IP limit    API-key auth     per-IP limit
                                 │               │              │
                         hit + redirect   per-key limit     HMAC verify
                                 │               │              │
                                 │          idempotency      event dedupe
                                 └───────────────┴──────────────┘
                                                 │
                                          SQLite (WAL)
```

## Contents

- [Highlights](#highlights)
- [Quick start](#quick-start)
- [API](#api)
- [Webhook signatures](#webhook-signatures)
- [Idempotency](#idempotency)
- [Rate limiting](#rate-limiting)
- [Configuration](#configuration)
- [Observability](#observability)
- [Security and design notes](#security-and-design-notes)
- [Testing](#testing)
- [Docker Compose](#docker-compose)
- [Layout](#layout)
- [Limitations](#limitations)

## Highlights

- **URL shortener** with custom or generated slugs, optional expiry, hit counters, and `410 Gone` for expired links.
- **Webhook receiver** that verifies `X-Signpost-Signature` over `<unix-seconds>.<raw-body>`, supports multiple secrets for rotation, and rejects stale timestamps.
- **Idempotency keys** for link creation, stored in SQLite: identical retries replay the original response, conflicting bodies return `422`, concurrent duplicates wait for the leader.
- **Rate limiting** per API key and per client IP, with standard `X-RateLimit-*` and `Retry-After` headers.
- **Structured logging** with request IDs, bounded fields, and no credential material.
- **Prometheus metrics** using a dependency-free registry, with route-pattern labels to keep cardinality low.
- **SQLite** via the pure-Go `modernc.org/sqlite` driver: a single static binary, no CGO.
- **Fail-fast configuration**, strict JSON decoding, request size limits, security headers, panic recovery, and graceful shutdown.

## Quick start

Requires Go 1.27+.

```bash
go run ./cmd/signpost
```

With no credentials configured, Signpost generates a development API key (key name `dev`) and a webhook secret for the source `demo`, then logs both as warnings. Copy them from the logs.

For a repeatable local setup, use environment variables:

**PowerShell**

```powershell
$env:SIGNPOST_API_KEYS = "demo:local-dev-token-0123456789"
$env:SIGNPOST_WEBHOOK_SECRETS = "demo:local-demo-secret-0123456789"
$env:SIGNPOST_PUBLIC_BASE_URL = "http://localhost:8080"
go run ./cmd/signpost
```

**Bash**

```bash
export SIGNPOST_API_KEYS="demo:local-dev-token-0123456789"
export SIGNPOST_WEBHOOK_SECRETS="demo:local-demo-secret-0123456789"
export SIGNPOST_PUBLIC_BASE_URL="http://localhost:8080"
go run ./cmd/signpost
```

Create a link and follow it:

```bash
curl -i -X POST http://localhost:8080/api/v1/links \
  -H "Authorization: Bearer local-dev-token-0123456789" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: create-promo-1" \
  -d '{"url":"https://example.com","slug":"promo"}'

curl -i http://localhost:8080/promo
```

PowerShell equivalent for the create call:

```powershell
$headers = @{
  Authorization     = "Bearer local-dev-token-0123456789"
  "Idempotency-Key" = "create-promo-1"
}
Invoke-RestMethod -Method Post -Uri http://localhost:8080/api/v1/links `
  -Headers $headers -ContentType "application/json" `
  -Body (@{ url = "https://example.com"; slug = "promo" } | ConvertTo-Json)
```

Send a signed webhook:

```powershell
./scripts/send-webhook.ps1 -Secret "local-demo-secret-0123456789"
```

or with `curl` and `openssl`:

```bash
secret="local-demo-secret-0123456789"
body='{"type":"demo.ping","message":"hello"}'
ts=$(date +%s)
sig=$(printf '%s.%s' "$ts" "$body" | openssl dgst -sha256 -hmac "$secret" -hex | awk '{print $NF}')
curl -i -X POST http://localhost:8080/webhooks/demo \
  -H "Content-Type: application/json" \
  -H "X-Signpost-Signature: t=$ts,v1=$sig" \
  -H "X-Event-Type: demo.ping" \
  -H "Idempotency-Key: delivery-1" \
  -d "$body"
```

## API

All admin endpoints accept either `Authorization: Bearer <token>` or `X-API-Key: <token>`. Errors use `application/problem+json`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/` | — | Small landing page |
| `GET` | `/healthz` | — | Liveness |
| `GET` | `/readyz` | — | Readiness (pings SQLite) |
| `GET` | `/metrics` | optional | Prometheus exposition |
| `POST` | `/api/v1/links` | admin | Create a short link |
| `GET` | `/api/v1/links?limit=50` | admin | List newest links |
| `GET` | `/api/v1/links/{slug}` | admin | Link metadata and hit count |
| `DELETE` | `/api/v1/links/{slug}` | admin | Delete a link |
| `GET` | `/api/v1/events?source=&limit=&before=` | admin | List event metadata, newest first |
| `GET` | `/api/v1/events/{id}` | admin | Event detail including JSON payload |
| `POST` | `/webhooks/{source}` | HMAC | Receive a signed webhook |
| `GET` | `/{slug}` | — | Redirect and increment the hit counter |

`/metrics` is public by default; set `SIGNPOST_METRICS_PUBLIC=false` to require an admin key.

### Create a link

```json
POST /api/v1/links
Authorization: Bearer <token>
Idempotency-Key: create-promo-1
Content-Type: application/json

{
  "url": "https://example.com/some/very/long/path",
  "slug": "promo",                    // optional; random if omitted
  "expires_at": "2027-01-01T00:00:00Z" // optional
}
```

Response `201 Created`:

```json
{
  "slug": "promo",
  "url": "https://example.com/some/very/long/path",
  "short_url": "http://localhost:8080/promo",
  "created_at": "2026-12-03T10:00:00Z",
  "expires_at": null,
  "created_by": "demo",
  "hits": 0,
  "last_hit_at": null,
  "expired": false
}
```

Validation rules:

- URL must be absolute `http`/`https`, at most 4096 characters.
- Custom slug: 3–64 characters of `[A-Za-z0-9_-]`, starting with a letter or digit. Reserved names such as `api`, `metrics`, and `webhooks` are rejected.
- `expires_at` must be in the future.
- Unknown JSON fields are rejected.
- Duplicate custom slug: `409 Conflict`.
- Invalid fields: `422 Unprocessable Entity` with a `fields` map.

Redirects return `302` with `Cache-Control: no-store` and `X-Robots-Tag: noindex`. Unknown slugs return `404`; expired slugs return `410`.

### Browse events

```bash
curl "http://localhost:8080/api/v1/events?source=demo&limit=50" \
  -H "Authorization: Bearer local-dev-token-0123456789"
```

List entries deliberately omit payloads so a page of events stays bounded:

```json
{
  "events": [
    {
      "id": "01KNP5V6Q7R8S9T0V1W2X3Y4Z5",
      "source": "demo",
      "type": "demo.ping",
      "idempotency_key": "delivery-1",
      "received_at": "2026-12-03T10:00:00Z",
      "remote_ip": "127.0.0.1"
    }
  ],
  "count": 1,
  "next_cursor": null
}
```

Pass `next_cursor` as `before` to fetch the next page. Event IDs are ULID-shaped, so ID ordering is chronological. `GET /api/v1/events/{id}` includes `payload`, stored diagnostic `headers`, and `signature_timestamp`.

## Webhook signatures

Header:

```
X-Signpost-Signature: t=<unix-seconds>,v1=<hex hmac>[,v1=<hex hmac>...]
```

Signed bytes:

```
<unix-seconds> "." <exact raw request body>
```

HMAC algorithm: SHA-256. Use the **raw** body bytes, before any JSON parsing or transformation.

Verification rules:

1. `t` must be within `SIGNPOST_SIGNATURE_TOLERANCE` (default 5 minutes) in either direction.
2. The HMAC must match **any** configured `v1` for that source, compared in constant time.
3. Multiple `v1` values and multiple configured secrets support rotation. Add the new secret, deploy, then remove the old one.
4. The body must be valid, non-empty JSON; signatures are checked first so unauthenticated payloads are rejected cheaply.
5. Replays are bounded by the timestamp window and deduped by idempotency key.

Idempotency for webhooks:

- `Idempotency-Key` is used when present.
- Otherwise `X-Event-ID` is used as `evt:<value>`.
- A duplicate returns `200` with the existing event ID and `"duplicate": true`.
- A new event returns `202` and a `Location` header.

Stored diagnostic headers are limited to `Content-Type`, `User-Agent`, `X-Event-ID`, `X-Event-Type`, and `Idempotency-Key`. Signature and authorization headers are never stored.

Configure secrets either as JSON (best for rotation) or as a compact list:

```bash
# JSON: source -> list of secrets
export SIGNPOST_WEBHOOK_SECRETS='{"stripe":["new-secret-0123456789","old-secret-0123456789"]}'

# Compact: source:secret,source:secret
export SIGNPOST_WEBHOOK_SECRETS="demo:local-demo-secret-0123456789"

# Fallback for any source not listed above
export SIGNPOST_WEBHOOK_SECRET="shared-secret-0123456789"
```

Secrets must be at least 16 characters. Sources must match `[a-z0-9][a-z0-9_-]{1,63}`. An unconfigured source returns `503`, not an unsigned write.

## Idempotency

`POST /api/v1/links` accepts an `Idempotency-Key` header (1–255 visible ASCII characters). Keys are scoped to the authenticated key name and the endpoint.

| Situation | Result |
| --- | --- |
| First use | Handler executes; response is stored in SQLite |
| Same key + same method/path/body | Stored status, body, `Content-Type`, and `Location` are replayed with `Idempotency-Replayed: true` |
| Same key + different body | `422 idempotency conflict` |
| Concurrent duplicate while the first is running | Waits up to 2s, then replays; otherwise `409` with `Retry-After: 1` |
| Original returns `5xx` or `429` | Record is released; retry can execute |
| Unused record | Purged after `SIGNPOST_IDEMPOTENCY_TTL` (default 24h) |

The record is claimed with an atomic insert, so correctness does not depend on a single process. Abandoned in-progress claims older than 2 minutes are taken over. Responses are capped at 64 KiB for storage.

Webhook ingestion has its own durable `(source, idempotency_key)` uniqueness constraint; no link-creation key is needed.

## Rate limiting

Independent in-process token buckets:

| Scope | Key | Default |
| --- | --- | --- |
| Admin routes | API key name | 120/min, burst 40 |
| Short-link redirects | Client IP | 600/min, burst 100 |
| Webhook intake | Client IP | 600/min, burst 120 |

Every limited response includes:

```
X-RateLimit-Limit: 120
X-RateLimit-Remaining: 39
X-RateLimit-Reset: 2
```

Rejected requests get `429 Too Many Requests`, a problem body, and `Retry-After` in seconds. Webhooks are limited **before** HMAC verification so unauthenticated floods do not consume CPU. Client IPs honor `X-Forwarded-For`/`X-Real-IP` only when `SIGNPOST_TRUST_PROXY=true`.

Buckets refill continuously and are swept lazily after 10 minutes of inactivity, so the limiter needs no background goroutine.

## Configuration

Environment variables only (the compose file reads `.env`; `go run` does not). Empty values are treated as unset.

| Variable | Default | Notes |
| --- | --- | --- |
| `SIGNPOST_ADDR` | `:8080` | Listen address |
| `SIGNPOST_DB` | `signpost.db` | SQLite path; parent directories are created |
| `SIGNPOST_PUBLIC_BASE_URL` | request host | Origin used to build `short_url`; no path/query |
| `SIGNPOST_TRUST_PROXY` | `false` | Honor forwarding headers for client IP and HTTPS detection |
| `SIGNPOST_API_KEYS` | generated `dev` key | `name:token,name:token`; names lowercase; tokens ≥16 chars |
| `SIGNPOST_WEBHOOK_SECRETS` | generated `demo` secret | JSON map or `source:secret` list |
| `SIGNPOST_WEBHOOK_SECRET` | — | Default secret for unlisted sources |
| `SIGNPOST_SIGNATURE_TOLERANCE` | `5m` | Positive Go duration |
| `SIGNPOST_MAX_BODY_BYTES` | `262144` | 1 KiB–16 MiB |
| `SIGNPOST_IDEMPOTENCY_TTL` | `24h` | Completed records; in-progress stale after 2m |
| `SIGNPOST_RATE_ADMIN_PER_MIN` / `_BURST` | `120` / `40` | Per API key |
| `SIGNPOST_RATE_REDIRECT_PER_MIN` / `_BURST` | `600` / `100` | Per client IP |
| `SIGNPOST_RATE_WEBHOOK_PER_MIN` / `_BURST` | `600` / `120` | Per client IP |
| `SIGNPOST_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SIGNPOST_LOG_FORMAT` | `json` | `json` or `text` |
| `SIGNPOST_METRICS_PUBLIC` | `true` | `false` requires an admin key for `/metrics` |
| `SIGNPOST_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown budget |

Invalid configuration fails at startup. Generated development credentials are logged at `WARN` so they are easy to find but impossible to miss.

## Observability

### Logs

JSON by default, one line per event. Access logs include a request ID, route pattern, status, duration, bytes, IP, user agent, and API key name:

```json
{"time":"2026-12-03T10:00:00.123Z","level":"INFO","msg":"http_request","service":"signpost","version":"dev","request_id":"req_7f3a...","method":"POST","path":"/api/v1/links","route":"POST /api/v1/links","status":201,"duration_ms":2.431,"bytes":191,"ip":"127.0.0.1","user_agent":"curl/8.5.0","api_key":"demo"}
```

Handlers also emit action logs such as `link created`, `webhook stored`, `webhook duplicate ignored`, and `idempotent replay`. Secrets and payloads are not logged. `X-Request-ID` is echoed when it matches `[A-Za-z0-9._:-]{8,64}`; otherwise a fresh `req_...` ID is generated.

### Metrics

Prometheus text exposition at `/metrics`.

| Metric | Type | Labels |
| --- | --- | --- |
| `signpost_build_info` | gauge | `version`, `go_version` |
| `signpost_http_requests_total` | counter | `method`, `route`, `status` |
| `signpost_http_request_duration_seconds` | histogram | `method`, `route` |
| `signpost_http_response_bytes_total` | counter | `method`, `route` |
| `signpost_links` | gauge | — |
| `signpost_events` | gauge | — |
| `signpost_links_created_total` | counter | `result` |
| `signpost_links_deleted_total` | counter | `result` |
| `signpost_link_redirects_total` | counter | `result` |
| `signpost_webhook_events_total` | counter | `source`, `result` |
| `signpost_webhook_signature_failures_total` | counter | `source`, `reason` |
| `signpost_idempotency_total` | counter | `result` |
| `signpost_rate_limited_total` | counter | `scope` |
| `signpost_auth_failures_total` | counter | `reason` |

Route labels are mux patterns (`GET /{slug}`, `POST /api/v1/links`), not raw paths. Webhook sources served by a default secret are folded into `source="default"`, and unknown sources become `source="unknown"`.

Example queries:

```promql
sum by (route, status) (rate(signpost_http_requests_total[5m]))
histogram_quantile(0.95, sum by (le, route) (rate(signpost_http_request_duration_seconds_bucket[5m])))
sum by (reason) (increase(signpost_webhook_signature_failures_total[15m]))
sum by (result) (rate(signpost_idempotency_total[5m]))
```

## Security and design notes

- **Constant-time credentials.** API tokens are hashed with SHA-256 and compared with `subtle.ConstantTimeCompare`; every configured key is checked without early exit. HMACs use `hmac.Equal`.
- **Signature before parsing.** Invalid or stale signatures are rejected before JSON decoding; the timestamp window bounds replay.
- **Durable idempotency.** Claims are inserted atomically in SQLite, so races across goroutines or processes converge. Stale claims are reclaimed.
- **Bounded resources.** Body size is capped, event lists omit payloads, response storage for idempotency is capped, and metric labels come from fixed sets.
- **Bounded error leakage.** 5xx responses and webhook auth failures return generic messages; detailed causes stay in logs.
- **Request hygiene.** Read-header/read/write/idle timeouts, 32 KiB header cap, `MaxBytesReader`, strict JSON, method-aware 404/405 handling, security headers, and panic recovery.
- **Storage.** SQLite WAL with `busy_timeout(5000)`, a pure-Go driver, and idempotent schema migration at startup. Expired links stay in the table so their slugs return `410` rather than becoming reusable; delete them explicitly if that behavior is undesirable.
- **Metrics exposure.** `/metrics` is public by default for a frictionless demo. In production, disable public metrics or put the service behind a private network.
- **Proxy trust.** Never set `SIGNPOST_TRUST_PROXY=true` unless a trusted proxy strips or overwrites forwarding headers.
- **Abuse.** The shortener does not fetch target URLs, so it has no SSRF surface, but it will redirect to any allowed `http(s)` URL. Add your own domain deny/allow policy if the deployment is public.

## Testing

```bash
go test ./...
go test -race ./...
go vet ./...
```

Coverage includes rate-limit bursts/refill/isolation, signature parsing/rotation/timestamp windows, ULID monotonicity, SQLite CRUD and dedupe/pagination, idempotency lifecycle and stale takeover, plus HTTP integration tests for auth, validation, expiry, concurrent idempotent creates, rate-limit headers, signed webhooks, pagination, body limits, routing, and metrics exposition.

## Docker Compose

```bash
cp .env.example .env   # change the credentials
docker compose up --build
```

- Signpost: <http://localhost:8080>
- Prometheus: <http://localhost:9090>
- Events are persisted in the `signpost-data` volume.

The compose defaults are development credentials; change them in `.env`.

## Layout

```
cmd/signpost/          main: config, signals, graceful shutdown, janitor
internal/api/          router, middleware, handlers, idempotency
internal/config/       env parsing and validation
internal/store/        SQLite schema and queries
internal/ratelimit/    keyed token buckets
internal/webhooksig/   timestamped HMAC verification
internal/obs/          metrics registry and request-scoped logging
internal/idgen/        ULID-shaped sortable IDs
deploy/                Prometheus scrape config
scripts/               signed webhook example
```

## Limitations

- Rate limits are per process. Horizontal scaling needs a shared limiter (Redis or similar); idempotency is already durable in SQLite.
- SQLite is a single-node datastore. For multi-node deployments, move the store interface to Postgres.
- Webhook payloads must be JSON and are logged, not delivered downstream. There is no retry/forwarding queue.
- Link listing is capped but not paginated; event listing is cursor-paginated.
- Admin API keys and secrets are loaded at startup; changes require a restart (webhook rotation does not require downtime because multiple secrets are accepted).
