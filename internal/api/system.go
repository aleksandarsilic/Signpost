package api

import (
	"bytes"
	"context"
	"html"
	"net/http"
	"strings"
	"time"
)

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.MetricsPublic {
		if _, ok := s.lookupAPIKey(r); !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="signpost"`)
			s.writeProblem(w, r, http.StatusUnauthorized, "unauthorized", "Metrics require an admin API key.")
			return
		}
	}
	var buf bytes.Buffer
	if _, err := s.registry.WriteTo(&buf); err != nil {
		s.internalError(w, r, "render metrics", err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) favicon(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
}

func (s *Server) landing(w http.ResponseWriter, r *http.Request) {
	page := `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Signpost</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
         background: #0b0f14; color: #d7e0ea;
         font: 16px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  main { width: min(680px, 90vw); padding: 2rem; border: 1px solid #24303c;
         border-radius: 14px; background: #10161d; box-shadow: 0 20px 60px #0008; }
  h1 { margin: 0 0 .25rem; font-size: 1.7rem; color: #8ee6c8; letter-spacing: .04em; }
  .ver { color: #66788c; font-size: .85rem; }
  p { margin: .9rem 0; color: #9fb0c2; }
  code { color: #f0c674; }
  ul { padding-left: 1.2rem; color: #9fb0c2; }
  li { margin: .35rem 0; }
  a { color: #8ab4f8; }
</style>
</head>
<body>
<main>
  <h1>Signpost</h1>
  <div class="ver">short links &middot; signed webhooks &middot; v{{VERSION}}</div>
  <p>Two surfaces, one hardened request pipeline: token-bucket rate limits,
     HMAC-SHA256 signature verification, durable idempotency keys, structured
     logs and Prometheus metrics.</p>
  <ul>
    <li><code>POST /api/v1/links</code> &mdash; shorten a URL (admin key)</li>
    <li><code>GET /{slug}</code> &mdash; redirect and count a hit</li>
    <li><code>POST /webhooks/{source}</code> &mdash; verified event intake</li>
    <li><code>GET /api/v1/events</code> &mdash; browse the event log (admin key)</li>
    <li><code>GET /metrics</code> &mdash; Prometheus exposition</li>
  </ul>
  <p>Health: <a href="/healthz">/healthz</a> &middot; Readiness: <a href="/readyz">/readyz</a></p>
</main>
</body>
</html>
`
	page = strings.ReplaceAll(page, "{{VERSION}}", html.EscapeString(s.version))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(page))
}
