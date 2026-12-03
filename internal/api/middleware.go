package api

import (
	"math"
	"net/http"
	"strconv"

	"signpost/internal/obs"
	"signpost/internal/ratelimit"
)

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := s.lookupAPIKey(r)
		if !ok {
			reason := "missing"
			if r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
				reason = "invalid"
			}
			s.met.authFailures.Inc(obs.Labels{"reason": reason})
			w.Header().Set("WWW-Authenticate", `Bearer realm="signpost"`)
			s.writeProblem(w, r, http.StatusUnauthorized, "unauthorized", "A valid admin API key is required.")
			return
		}
		ctx := obs.WithAPIKeyName(r.Context(), name)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) adminRateLimit(next http.Handler) http.Handler {
	return s.limit("admin", s.adminRL, func(r *http.Request) string {
		return "key:" + obs.APIKeyName(r.Context())
	}, next)
}

func (s *Server) redirectRateLimit(next http.Handler) http.Handler {
	return s.limit("redirect", s.redirectRL, func(r *http.Request) string {
		return "ip:" + s.clientIP(r)
	}, next)
}

func (s *Server) webhookRateLimit(next http.Handler) http.Handler {
	return s.limit("webhook", s.webhookRL, func(r *http.Request) string {
		return "ip:" + s.clientIP(r)
	}, next)
}

func (s *Server) limit(scope string, limiter *ratelimit.Limiter, keyFn func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := limiter.Allow(keyFn(r))
		h := w.Header()
		h.Set("X-RateLimit-Limit", strconv.Itoa(d.Limit))
		h.Set("X-RateLimit-Remaining", strconv.Itoa(d.Remaining))
		h.Set("X-RateLimit-Reset", strconv.Itoa(int(math.Ceil(d.ResetAfter.Seconds()))))
		if !d.Allowed {
			s.met.rateLimited.Inc(obs.Labels{"scope": scope})
			retry := int(math.Ceil(d.RetryAfter.Seconds()))
			if retry < 1 {
				retry = 1
			}
			h.Set("Retry-After", strconv.Itoa(retry))
			s.writeProblem(w, r, http.StatusTooManyRequests, "rate limit exceeded",
				"Too many requests; retry after "+strconv.Itoa(retry)+" seconds.")
			return
		}
		next.ServeHTTP(w, r)
	})
}
