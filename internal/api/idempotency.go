package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"signpost/internal/obs"
	"signpost/internal/store"
)

const maxStoredResponse = 64 << 10

// idempotent implements durable idempotency: the first request with a key
// executes the handler and stores the response; repeats with the same key and
// fingerprint replay it. Concurrent duplicates wait briefly for the leader.
// A different body under the same key is a 422, never a silent overwrite.
func (s *Server) idempotent(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}
		if !validIdempotencyKey(key) {
			s.writeProblem(w, r, http.StatusBadRequest, "invalid idempotency key",
				"Idempotency-Key must be 1-255 visible ASCII characters.")
			return
		}

		body, ok := s.readBody(w, r)
		if !ok {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		fingerprint := requestFingerprint(r, body)
		scope := name + ":" + obs.APIKeyName(r.Context())

		for attempt := 0; attempt < 2; attempt++ {
			rec, created, err := s.store.BeginIdem(r.Context(), scope, key, fingerprint, s.now())
			if err != nil {
				s.internalError(w, r, "begin idempotency key", err)
				return
			}
			if rec.Fingerprint != fingerprint {
				s.met.idempotency.Inc(obs.Labels{"result": "conflict"})
				s.writeProblem(w, r, http.StatusUnprocessableEntity, "idempotency conflict",
					"Idempotency-Key was already used for a different request.")
				return
			}
			if rec.IdemCompleted() {
				s.replayIdem(w, r, rec)
				return
			}
			if created {
				s.executeIdem(w, r, next, scope, key)
				return
			}

			// Another request owns the key. Wait for it to finish, then replay.
			rec, err = s.waitIdem(r.Context(), scope, key)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					// The leader failed and released the key; become the leader.
					continue
				}
				if errors.Is(err, errIdemInProgress) {
					s.met.idempotency.Inc(obs.Labels{"result": "in_progress"})
					w.Header().Set("Retry-After", "1")
					s.writeProblem(w, r, http.StatusConflict, "request in progress",
						"A request with this Idempotency-Key is still being processed; retry shortly.")
					return
				}
				s.internalError(w, r, "wait for idempotency key", err)
				return
			}
			if rec.Fingerprint != fingerprint {
				s.met.idempotency.Inc(obs.Labels{"result": "conflict"})
				s.writeProblem(w, r, http.StatusUnprocessableEntity, "idempotency conflict",
					"Idempotency-Key was already used for a different request.")
				return
			}
			s.replayIdem(w, r, rec)
			return
		}

		s.met.idempotency.Inc(obs.Labels{"result": "in_progress"})
		w.Header().Set("Retry-After", "1")
		s.writeProblem(w, r, http.StatusConflict, "request in progress",
			"A request with this Idempotency-Key is still being processed; retry shortly.")
	})
}

func (s *Server) executeIdem(w http.ResponseWriter, r *http.Request, next http.Handler, scope, key string) {
	// If the handler panics, release the key so a retry can make progress.
	// The panic is re-raised and handled by the outer recovery middleware.
	defer func() {
		if p := recover(); p != nil {
			s.abortIdem(scope, key)
			panic(p)
		}
	}()

	rw := &recordingWriter{dst: w, max: maxStoredResponse}
	next.ServeHTTP(rw, r)

	storeable := rw.status < 500 && rw.status != http.StatusTooManyRequests && !rw.truncated
	if !storeable {
		s.abortIdem(scope, key)
		if rw.truncated {
			obs.Logger(r.Context()).Warn("idempotent response too large to store", "scope", scope)
		}
		return
	}

	// Persist even if the client went away; a retry should still see the result.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.store.CompleteIdem(ctx, scope, key, rw.status, replayableHeaders(rw.dst.Header()), rw.buf.Bytes(), s.now()); err != nil {
		obs.Logger(r.Context()).Error("store idempotent response", "error", err, "scope", scope)
		s.abortIdem(scope, key)
		return
	}
	s.met.idempotency.Inc(obs.Labels{"result": "stored"})
}

func (s *Server) replayIdem(w http.ResponseWriter, r *http.Request, rec *store.IdemRecord) {
	for k, vs := range rec.Headers {
		if !replayHeaderAllowed(k) {
			continue
		}
		w.Header()[k] = vs
	}
	w.Header().Set("Idempotency-Replayed", "true")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(rec.Status)
	_, _ = w.Write(rec.Body)

	s.met.idempotency.Inc(obs.Labels{"result": "replay"})
	obs.Logger(r.Context()).Info("idempotent replay",
		"scope", rec.Scope,
		"key", truncate(rec.Key, 64),
		"status", rec.Status,
	)
}

func (s *Server) abortIdem(scope, key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.store.AbortIdem(ctx, scope, key); err != nil {
		s.log.Error("abort idempotency key", "error", err, "scope", scope)
	}
}

func (s *Server) waitIdem(ctx context.Context, scope, key string) (*store.IdemRecord, error) {
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(s.idemWait)
	defer timeout.Stop()

	for {
		rec, err := s.store.GetIdem(ctx, scope, key)
		switch {
		case err == nil && rec.IdemCompleted():
			return rec, nil
		case err == nil:
			// still in progress
		case errors.Is(err, store.ErrNotFound):
			return nil, store.ErrNotFound
		default:
			return nil, err
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeout.C:
			return nil, errIdemInProgress
		case <-ticker.C:
		}
	}
}

func requestFingerprint(r *http.Request, body []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%s\n", r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func replayableHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string)
	for name, values := range h {
		if replayHeaderAllowed(name) {
			out[name] = append([]string(nil), values...)
		}
	}
	return out
}

func replayHeaderAllowed(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Content-Type", "Location", "ETag", "Allow", "WWW-Authenticate":
		return true
	default:
		return false
	}
}

// recordingWriter forwards the response to the client while capturing a copy
// for durable replay.
type recordingWriter struct {
	dst       http.ResponseWriter
	status    int
	wrote     bool
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (rw *recordingWriter) Header() http.Header { return rw.dst.Header() }

func (rw *recordingWriter) WriteHeader(code int) {
	if rw.wrote {
		return
	}
	rw.status = code
	rw.wrote = true
	rw.dst.WriteHeader(code)
}

func (rw *recordingWriter) Write(p []byte) (int, error) {
	if !rw.wrote {
		rw.WriteHeader(http.StatusOK)
	}
	if remaining := rw.max - rw.buf.Len(); remaining > 0 {
		if len(p) <= remaining {
			_, _ = rw.buf.Write(p)
		} else {
			_, _ = rw.buf.Write(p[:remaining])
			rw.truncated = true
		}
	} else if len(p) > 0 {
		rw.truncated = true
	}
	return rw.dst.Write(p)
}

func (rw *recordingWriter) Unwrap() http.ResponseWriter { return rw.dst }

// internalError logs the cause and returns a generic 500 without leaking
// implementation details.
func (s *Server) internalError(w http.ResponseWriter, r *http.Request, action string, err error) {
	obs.Logger(r.Context()).Error(action, "error", err, "path", r.URL.Path)
	s.writeProblem(w, r, http.StatusInternalServerError, "internal error", "The request could not be completed.")
}
