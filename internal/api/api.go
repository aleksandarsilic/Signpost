// Package api wires configuration, storage and middleware into an HTTP service.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"signpost/internal/config"
	"signpost/internal/obs"
	"signpost/internal/ratelimit"
	"signpost/internal/store"
	"signpost/internal/webhooksig"
)

// Options are the dependencies of a Server.
type Options struct {
	Config  config.Config
	Store   *store.Store
	Logger  *slog.Logger
	Metrics *obs.Registry
	Now     func() time.Time
	Version string
	// IdemWait bounds how long a duplicate request waits for the original
	// request to finish before returning 409. Defaults to 2s.
	IdemWait time.Duration
}

// Server implements the Signpost HTTP API.
type Server struct {
	cfg        config.Config
	store      *store.Store
	log        *slog.Logger
	registry   *obs.Registry
	httpMet    *obs.HTTPMetrics
	met        *metricSet
	adminRL    *ratelimit.Limiter
	redirectRL *ratelimit.Limiter
	webhookRL  *ratelimit.Limiter
	verifier   *webhooksig.Verifier
	now        func() time.Time
	idemWait   time.Duration
	version    string
	apiKeys    []apiKey
	mux        *http.ServeMux
	handler    http.Handler
}

type apiKey struct {
	name string
	hash [sha256.Size]byte
}

type metricSet struct {
	linksCreated  *obs.CounterVec
	linksDeleted  *obs.CounterVec
	redirects     *obs.CounterVec
	webhookEvents *obs.CounterVec
	sigFailures   *obs.CounterVec
	idempotency   *obs.CounterVec
	rateLimited   *obs.CounterVec
	authFailures  *obs.CounterVec
}

// New constructs a Server and its handler chain.
func New(opts Options) *Server {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	cfg := opts.Config
	registry := opts.Metrics
	if registry == nil {
		registry = obs.NewRegistry()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	wait := opts.IdemWait
	if wait <= 0 {
		wait = 2 * time.Second
	}

	s := &Server{
		cfg:      cfg,
		store:    opts.Store,
		log:      logger,
		registry: registry,
		httpMet:  obs.NewHTTPMetrics(registry),
		now:      now,
		idemWait: wait,
		version:  version,
	}
	s.met = &metricSet{
		linksCreated:  obs.NewCounterVec(registry, "signpost_links_created_total", "Link creation attempts.", "result"),
		linksDeleted:  obs.NewCounterVec(registry, "signpost_links_deleted_total", "Link deletion attempts.", "result"),
		redirects:     obs.NewCounterVec(registry, "signpost_link_redirects_total", "Short link resolutions.", "result"),
		webhookEvents: obs.NewCounterVec(registry, "signpost_webhook_events_total", "Webhook deliveries by result.", "source", "result"),
		sigFailures:   obs.NewCounterVec(registry, "signpost_webhook_signature_failures_total", "Rejected webhook signatures.", "source", "reason"),
		idempotency:   obs.NewCounterVec(registry, "signpost_idempotency_total", "Idempotent request outcomes.", "result"),
		rateLimited:   obs.NewCounterVec(registry, "signpost_rate_limited_total", "Requests rejected by the rate limiter.", "scope"),
		authFailures:  obs.NewCounterVec(registry, "signpost_auth_failures_total", "Rejected admin credentials.", "reason"),
	}
	s.adminRL = ratelimit.New(toLimit(cfg.RateAdmin), ratelimit.WithClock(now))
	s.redirectRL = ratelimit.New(toLimit(cfg.RateRedirect), ratelimit.WithClock(now))
	s.webhookRL = ratelimit.New(toLimit(cfg.RateWebhook), ratelimit.WithClock(now))
	s.verifier = webhooksig.NewVerifier(cfg.SignatureTolerance, webhooksig.WithClock(now))

	for token, name := range cfg.APITokens {
		s.apiKeys = append(s.apiKeys, apiKey{name: name, hash: sha256.Sum256([]byte(token))})
	}

	s.registerGauges()
	s.buildMux()

	s.handler = s.requestID(s.observe(s.securityHeaders(s.bodyLimit(http.HandlerFunc(s.dispatch)))))
	return s
}

func toLimit(r config.Rate) ratelimit.Config {
	return ratelimit.Config{PerMinute: r.PerMinute, Burst: r.Burst}
}

func (s *Server) registerGauges() {
	if s.store == nil {
		return
	}
	count := func(fn func(context.Context) (int64, error)) func() float64 {
		return func() float64 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			n, err := fn(ctx)
			if err != nil {
				return 0
			}
			return float64(n)
		}
	}
	obs.NewGaugeFunc(s.registry, "signpost_links", "Number of stored short links.", count(s.store.CountLinks))
	obs.NewGaugeFunc(s.registry, "signpost_events", "Number of stored webhook events.", count(s.store.CountEvents))
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// Registry exposes the metrics registry for build-info registration.
func (s *Server) Registry() *obs.Registry { return s.registry }

func (s *Server) buildMux() {
	s.mux = http.NewServeMux()

	s.mux.Handle("GET /{$}", s.route("GET /{$}", http.HandlerFunc(s.landing)))
	s.mux.Handle("GET /healthz", s.route("GET /healthz", http.HandlerFunc(s.health)))
	s.mux.Handle("GET /readyz", s.route("GET /readyz", http.HandlerFunc(s.readiness)))
	s.mux.Handle("GET /metrics", s.route("GET /metrics", http.HandlerFunc(s.metrics)))
	s.mux.Handle("GET /favicon.ico", s.route("GET /favicon.ico", http.HandlerFunc(s.favicon)))
	s.mux.Handle("GET /robots.txt", s.route("GET /robots.txt", http.HandlerFunc(s.robots)))

	createLink := s.route("POST /api/v1/links", s.requireAdmin(s.adminRateLimit(s.idempotent("links.create", http.HandlerFunc(s.createLink)))))
	s.mux.Handle("POST /api/v1/links", createLink)
	s.mux.Handle("GET /api/v1/links", s.route("GET /api/v1/links", s.requireAdmin(s.adminRateLimit(http.HandlerFunc(s.listLinks)))))
	s.mux.Handle("GET /api/v1/links/{slug}", s.route("GET /api/v1/links/{slug}", s.requireAdmin(s.adminRateLimit(http.HandlerFunc(s.getLink)))))
	s.mux.Handle("DELETE /api/v1/links/{slug}", s.route("DELETE /api/v1/links/{slug}", s.requireAdmin(s.adminRateLimit(http.HandlerFunc(s.deleteLink)))))
	s.mux.Handle("GET /api/v1/events", s.route("GET /api/v1/events", s.requireAdmin(s.adminRateLimit(http.HandlerFunc(s.listEvents)))))
	s.mux.Handle("GET /api/v1/events/{id}", s.route("GET /api/v1/events/{id}", s.requireAdmin(s.adminRateLimit(http.HandlerFunc(s.getEvent)))))

	s.mux.Handle("POST /webhooks/{source}", s.route("POST /webhooks/{source}", s.webhookRateLimit(http.HandlerFunc(s.receiveWebhook))))
	s.mux.Handle("GET /{slug}", s.route("GET /{slug}", s.redirectRateLimit(http.HandlerFunc(s.redirect))))
}

// route freezes the mux pattern as the metrics/log route label. Recording the
// pattern (not the raw path) keeps label cardinality bounded.
func (s *Server) route(label string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		obs.SetRoute(r.Context(), label)
		next.ServeHTTP(w, r)
	})
}

// dispatch resolves the mux handler. On a miss it distinguishes 405 from 404
// and returns a JSON problem instead of the stdlib's plain-text page.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	if _, pattern := s.mux.Handler(r); pattern != "" {
		// Go through ServeHTTP so wildcard path values are populated.
		s.mux.ServeHTTP(w, r)
		return
	}

	var allowed []string
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		if method == r.Method {
			continue
		}
		probe := r.Clone(r.Context())
		probe.Method = method
		probe.Body = http.NoBody
		if _, p := s.mux.Handler(probe); p != "" {
			allowed = append(allowed, method)
		}
	}
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		s.writeProblem(w, r, http.StatusMethodNotAllowed, "method not allowed", "The route exists but does not accept "+r.Method+".")
		return
	}
	s.writeProblem(w, r, http.StatusNotFound, "not found", "No route matches "+r.URL.Path+".")
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !validRequestID(id) {
			id = newRequestID()
		}
		w.Header().Set("X-Request-ID", id)
		ctx := obs.WithRequestID(r.Context(), id)
		ctx = obs.WithLogger(ctx, s.log.With("request_id", id))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx, _ := obs.WithRoute(r.Context())
		r = r.WithContext(ctx)
		rw := &responseRecorder{ResponseWriter: w, status: http.StatusOK}

		defer func() {
			if p := recover(); p != nil {
				obs.Logger(r.Context()).Error("panic recovered",
					"panic", fmt.Sprint(p),
					"stack", string(debug.Stack()),
				)
				if !rw.wroteHeader {
					s.writeProblem(rw, r, http.StatusInternalServerError, "internal error", "The request could not be completed.")
				}
			}
			route := obs.Route(r.Context())
			s.httpMet.Observe(r.Method, route, strconv.Itoa(rw.status), time.Since(start), rw.bytes)

			level := slog.LevelInfo
			if rw.status >= 500 {
				level = slog.LevelError
			} else if rw.status == http.StatusTooManyRequests || rw.status == http.StatusUnauthorized {
				level = slog.LevelWarn
			}
			obs.Logger(r.Context()).Log(r.Context(), level, "http_request",
				"method", r.Method,
				"path", r.URL.Path,
				"route", route,
				"status", rw.status,
				"duration_ms", float64(time.Since(start).Microseconds())/1000,
				"bytes", rw.bytes,
				"ip", s.clientIP(r),
				"user_agent", truncate(r.UserAgent(), 200),
				"api_key", obs.APIKeyName(r.Context()),
			)
		}()

		next.ServeHTTP(rw, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

type responseRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
}

func (rw *responseRecorder) WriteHeader(code int) {
	if rw.wroteHeader {
		return
	}
	rw.status = code
	rw.wroteHeader = true
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseRecorder) Write(p []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := rw.ResponseWriter.Write(p)
	rw.bytes += n
	return n, err
}

func (rw *responseRecorder) Unwrap() http.ResponseWriter { return rw.ResponseWriter }

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// clientIP returns the caller address, honoring forwarding headers only when
// the operator explicitly declares the service sits behind a trusted proxy.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(first)); ip != nil {
				return ip.String()
			}
		}
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
			if ip := net.ParseIP(xr); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// lookupAPIKey compares a presented token against every configured key using
// fixed-length digests and constant-time comparison. The loop intentionally
// does not exit early.
func (s *Server) lookupAPIKey(r *http.Request) (string, bool) {
	token := ""
	if auth := r.Header.Get("Authorization"); auth != "" {
		scheme, value, ok := strings.Cut(auth, " ")
		if ok && strings.EqualFold(scheme, "Bearer") {
			token = strings.TrimSpace(value)
		}
	}
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if token == "" {
		return "", false
	}
	presented := sha256.Sum256([]byte(token))
	name := ""
	matched := false
	for _, k := range s.apiKeys {
		if subtle.ConstantTimeCompare(presented[:], k.hash[:]) == 1 {
			name = k.name
			matched = true
		}
	}
	return name, matched
}

var errIdemInProgress = errors.New("idempotency key is being processed")
