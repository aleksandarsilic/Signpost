// Package config loads runtime configuration from environment variables.
//
// Configuration is validated up front so the process fails fast instead of
// discovering a bad rate limit or short HMAC secret at request time.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Rate is a token-bucket policy.
type Rate struct {
	PerMinute float64
	Burst     int
}

// Config is the fully validated runtime configuration.
type Config struct {
	Addr          string
	DBPath        string
	PublicBaseURL string
	TrustProxy    bool

	// APITokens maps a bearer token to a stable key name used for logs,
	// metrics and idempotency namespacing.
	APITokens map[string]string

	// WebhookSecrets maps a source name to one or more HMAC secrets. Multiple
	// secrets permit rotation: any matching secret is accepted.
	WebhookSecrets map[string][][]byte
	// DefaultWebhookSecrets are used for sources without an explicit entry.
	DefaultWebhookSecrets [][]byte

	// Generated* are populated only when no credentials were configured. They
	// are logged once at startup to make local development approachable.
	GeneratedAPIKey        string
	GeneratedWebhookSecret string

	SignatureTolerance time.Duration
	MaxBodyBytes       int64
	IdempotencyTTL     time.Duration

	RateAdmin    Rate
	RateRedirect Rate
	RateWebhook  Rate

	LogLevel      slog.Level
	LogFormat     string // "json" or "text"
	MetricsPublic bool

	ShutdownTimeout time.Duration
}

var (
	keyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	sourceRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
)

// Default returns development-friendly defaults without credentials.
func Default() Config {
	return Config{
		Addr:               ":8080",
		DBPath:             "signpost.db",
		APITokens:          map[string]string{},
		WebhookSecrets:     map[string][][]byte{},
		SignatureTolerance: 5 * time.Minute,
		MaxBodyBytes:       256 << 10, // 256 KiB
		IdempotencyTTL:     24 * time.Hour,
		RateAdmin:          Rate{PerMinute: 120, Burst: 40},
		RateRedirect:       Rate{PerMinute: 600, Burst: 100},
		RateWebhook:        Rate{PerMinute: 600, Burst: 120},
		LogLevel:           slog.LevelInfo,
		LogFormat:          "json",
		MetricsPublic:      true,
		ShutdownTimeout:    10 * time.Second,
	}
}

// Load reads environment variables over the defaults.
func Load() (Config, error) {
	cfg := Default()
	var err error

	if v := env("SIGNPOST_ADDR"); v != "" {
		cfg.Addr = v
	}
	if v := env("SIGNPOST_DB"); v != "" {
		cfg.DBPath = v
	}
	cfg.TrustProxy, err = envBool("SIGNPOST_TRUST_PROXY", false)
	if err != nil {
		return cfg, err
	}
	cfg.MetricsPublic, err = envBool("SIGNPOST_METRICS_PUBLIC", true)
	if err != nil {
		return cfg, err
	}

	if v := env("SIGNPOST_PUBLIC_BASE_URL"); v != "" {
		base, err := normalizeBaseURL(v)
		if err != nil {
			return cfg, fmt.Errorf("SIGNPOST_PUBLIC_BASE_URL: %w", err)
		}
		cfg.PublicBaseURL = base
	}

	if cfg.SignatureTolerance, err = envDuration("SIGNPOST_SIGNATURE_TOLERANCE", cfg.SignatureTolerance); err != nil {
		return cfg, err
	}
	if cfg.IdempotencyTTL, err = envDuration("SIGNPOST_IDEMPOTENCY_TTL", cfg.IdempotencyTTL); err != nil {
		return cfg, err
	}
	if cfg.ShutdownTimeout, err = envDuration("SIGNPOST_SHUTDOWN_TIMEOUT", cfg.ShutdownTimeout); err != nil {
		return cfg, err
	}
	if cfg.SignatureTolerance <= 0 || cfg.IdempotencyTTL <= 0 || cfg.ShutdownTimeout <= 0 {
		return cfg, fmt.Errorf("durations must be positive")
	}

	if v := env("SIGNPOST_MAX_BODY_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1024 || n > 16<<20 {
			return cfg, fmt.Errorf("SIGNPOST_MAX_BODY_BYTES must be between 1024 and 16777216")
		}
		cfg.MaxBodyBytes = n
	}

	if cfg.RateAdmin, err = envRate("SIGNPOST_RATE_ADMIN", cfg.RateAdmin); err != nil {
		return cfg, err
	}
	if cfg.RateRedirect, err = envRate("SIGNPOST_RATE_REDIRECT", cfg.RateRedirect); err != nil {
		return cfg, err
	}
	if cfg.RateWebhook, err = envRate("SIGNPOST_RATE_WEBHOOK", cfg.RateWebhook); err != nil {
		return cfg, err
	}

	if v := strings.ToLower(env("SIGNPOST_LOG_LEVEL")); v != "" {
		switch v {
		case "debug":
			cfg.LogLevel = slog.LevelDebug
		case "info":
			cfg.LogLevel = slog.LevelInfo
		case "warn", "warning":
			cfg.LogLevel = slog.LevelWarn
		case "error":
			cfg.LogLevel = slog.LevelError
		default:
			return cfg, fmt.Errorf("SIGNPOST_LOG_LEVEL must be debug, info, warn or error")
		}
	}
	if v := strings.ToLower(env("SIGNPOST_LOG_FORMAT")); v != "" {
		if v != "json" && v != "text" {
			return cfg, fmt.Errorf("SIGNPOST_LOG_FORMAT must be json or text")
		}
		cfg.LogFormat = v
	}

	if v := env("SIGNPOST_API_KEYS"); v != "" {
		tokens, err := parseAPITokens(v)
		if err != nil {
			return cfg, fmt.Errorf("SIGNPOST_API_KEYS: %w", err)
		}
		cfg.APITokens = tokens
	}

	if v := env("SIGNPOST_WEBHOOK_SECRETS"); v != "" {
		secrets, err := parseWebhookSecrets(v)
		if err != nil {
			return cfg, fmt.Errorf("SIGNPOST_WEBHOOK_SECRETS: %w", err)
		}
		cfg.WebhookSecrets = secrets
	}
	if v := env("SIGNPOST_WEBHOOK_SECRET"); v != "" {
		if len(v) < 16 {
			return cfg, fmt.Errorf("SIGNPOST_WEBHOOK_SECRET must be at least 16 characters")
		}
		cfg.DefaultWebhookSecrets = [][]byte{[]byte(v)}
	}

	if len(cfg.APITokens) == 0 {
		token, err := randomToken()
		if err != nil {
			return cfg, err
		}
		cfg.APITokens[token] = "dev"
		cfg.GeneratedAPIKey = token
	}
	if len(cfg.WebhookSecrets) == 0 && len(cfg.DefaultWebhookSecrets) == 0 {
		secret, err := randomToken()
		if err != nil {
			return cfg, err
		}
		cfg.WebhookSecrets["demo"] = [][]byte{[]byte(secret)}
		cfg.GeneratedWebhookSecret = secret
	}

	return cfg, nil
}

func env(name string) string { return strings.TrimSpace(os.Getenv(name)) }

func envBool(name string, def bool) (bool, error) {
	v := env(name)
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def, fmt.Errorf("%s must be a boolean (true/false)", name)
	}
	return b, nil
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	v := env(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}

func envRate(prefix string, def Rate) (Rate, error) {
	if v := env(prefix + "_PER_MIN"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1e6 {
			return def, fmt.Errorf("%s_PER_MIN must be a number between 0 and 1000000", prefix)
		}
		def.PerMinute = f
	}
	if v := env(prefix + "_BURST"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1e6 {
			return def, fmt.Errorf("%s_BURST must be an integer between 1 and 1000000", prefix)
		}
		def.Burst = n
	}
	return def, nil
}

func normalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("must be an absolute http(s) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("must not contain credentials, a path, query or fragment")
	}
	return u.Scheme + "://" + u.Host, nil
}

func parseAPITokens(raw string) (map[string]string, error) {
	out := make(map[string]string)
	names := make(map[string]bool)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, token, ok := strings.Cut(entry, ":")
		name = strings.TrimSpace(name)
		token = strings.TrimSpace(token)
		if !ok || !keyNameRE.MatchString(name) {
			return nil, fmt.Errorf("entry %q must be name:token with a lowercase name", entry)
		}
		if len(token) < 16 {
			return nil, fmt.Errorf("token for %q must be at least 16 characters", name)
		}
		if names[name] {
			return nil, fmt.Errorf("duplicate key name %q", name)
		}
		if _, exists := out[token]; exists {
			return nil, fmt.Errorf("duplicate token for %q", name)
		}
		names[name] = true
		out[token] = name
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no keys found")
	}
	return out, nil
}

// parseWebhookSecrets accepts either JSON:
//
//	{"stripe": ["whsec_a", "whsec_b"], "github": ["s3cret"]}
//
// or the compact form:
//
//	stripe:whsec_a,github:s3cret
func parseWebhookSecrets(raw string) (map[string][][]byte, error) {
	out := make(map[string][][]byte)
	if strings.HasPrefix(raw, "{") {
		var parsed map[string][]string
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		for source, values := range parsed {
			if !sourceRE.MatchString(source) {
				return nil, fmt.Errorf("invalid source name %q", source)
			}
			for _, v := range values {
				if len(v) < 16 {
					return nil, fmt.Errorf("secret for %q must be at least 16 characters", source)
				}
				out[source] = append(out[source], []byte(v))
			}
			if len(out[source]) == 0 {
				return nil, fmt.Errorf("source %q has no secrets", source)
			}
		}
	} else {
		for _, entry := range strings.Split(raw, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			source, secret, ok := strings.Cut(entry, ":")
			source = strings.TrimSpace(source)
			secret = strings.TrimSpace(secret)
			if !ok || !sourceRE.MatchString(source) {
				return nil, fmt.Errorf("entry %q must be source:secret", entry)
			}
			if len(secret) < 16 {
				return nil, fmt.Errorf("secret for %q must be at least 16 characters", source)
			}
			out[source] = append(out[source], []byte(secret))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no secrets found")
	}
	return out, nil
}

func randomToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate credential: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
