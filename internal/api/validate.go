package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	slugRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$`)
	sourceRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	requestIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,64}$`)
)

var reservedSlugs = map[string]bool{
	"api": true, "healthz": true, "readyz": true, "metrics": true,
	"webhooks": true, "admin": true, "static": true, "favicon.ico": true,
	"robots.txt": true, "signpost": true,
}

// validateSlug checks a custom vanity slug.
func validateSlug(slug string) error {
	if !slugRE.MatchString(slug) {
		return fmt.Errorf("must be 3-64 characters of letters, digits, '-' or '_' and start with a letter or digit")
	}
	if reservedSlugs[strings.ToLower(slug)] {
		return fmt.Errorf("is reserved")
	}
	return nil
}

// newSlug returns an 8-character URL-safe random slug.
func newSlug() (string, error) {
	for attempts := 0; attempts < 5; attempts++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("generate slug: %w", err)
		}
		candidate := base64.RawURLEncoding.EncodeToString(b[:])
		if slugRE.MatchString(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("generate slug: exhausted attempts")
}

// validateTarget accepts only absolute http(s) URLs.
func validateTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", fmt.Errorf("is required")
	}
	if len(target) > 4096 {
		return "", fmt.Errorf("must be at most 4096 characters")
	}
	if strings.ContainsAny(target, "\r\n\t") {
		return "", fmt.Errorf("must not contain control characters")
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("must be a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("must use http or https")
	}
	if u.Host == "" {
		return "", fmt.Errorf("must include a host")
	}
	return target, nil
}

func validRequestID(id string) bool { return requestIDRE.MatchString(id) }

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req_fallback"
	}
	return "req_" + hex.EncodeToString(b[:])
}

func validIdempotencyKey(key string) bool {
	if key == "" || len(key) > 255 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if s.cfg.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}

// sourceLabel bounds webhook metric cardinality: only explicitly configured
// sources get their own label; anything served by the default secret is folded
// into "default".
func (s *Server) sourceLabel(source string) string {
	if _, ok := s.cfg.WebhookSecrets[source]; ok {
		return source
	}
	if len(s.cfg.DefaultWebhookSecrets) > 0 {
		return "default"
	}
	return "unknown"
}

func (s *Server) secretsFor(source string) [][]byte {
	if secrets, ok := s.cfg.WebhookSecrets[source]; ok {
		return secrets
	}
	return s.cfg.DefaultWebhookSecrets
}

// curatedHeaders stores only the headers that are useful for debugging, never
// Authorization or signature material.
func curatedHeaders(r *http.Request) map[string]string {
	out := map[string]string{}
	for _, name := range []string{"Content-Type", "User-Agent", "X-Event-ID", "X-Event-Type", "Idempotency-Key"} {
		if v := r.Header.Get(name); v != "" {
			out[name] = truncate(v, 512)
		}
	}
	return out
}

func queryInt(r *http.Request, name string, def, min, max int) (int, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", name, min, max)
	}
	return n, nil
}

// normalizeIP is used by tests and diagnostics.
func normalizeIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}
