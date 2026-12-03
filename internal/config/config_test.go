package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func clearSignpostEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "SIGNPOST_") {
			t.Setenv(key, "")
		}
	}
}

func TestLoadDefaultsGenerateCredentials(t *testing.T) {
	clearSignpostEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Addr != ":8080" || cfg.DBPath != "signpost.db" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if cfg.GeneratedAPIKey == "" {
		t.Fatal("expected a generated development API key")
	}
	if cfg.APITokens[cfg.GeneratedAPIKey] != "dev" {
		t.Fatalf("generated key not registered: %+v", cfg.APITokens)
	}
	if cfg.GeneratedWebhookSecret == "" || len(cfg.WebhookSecrets["demo"]) != 1 {
		t.Fatalf("generated webhook secret missing: %+v", cfg.WebhookSecrets)
	}
	if string(cfg.WebhookSecrets["demo"][0]) != cfg.GeneratedWebhookSecret {
		t.Fatal("generated webhook secret mismatch")
	}
	if cfg.RateAdmin.PerMinute != 120 || cfg.SignatureTolerance != 5*time.Minute {
		t.Fatalf("rate/tolerance defaults: %+v", cfg)
	}
}

func TestLoadAPITokens(t *testing.T) {
	clearSignpostEnv(t)
	t.Setenv("SIGNPOST_API_KEYS", "prod:abcdefghijklmnop,ci:qrstuvwxyz012345")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.GeneratedAPIKey != "" {
		t.Fatal("explicit keys should suppress generated credentials")
	}
	if cfg.APITokens["abcdefghijklmnop"] != "prod" || cfg.APITokens["qrstuvwxyz012345"] != "ci" {
		t.Fatalf("tokens = %+v", cfg.APITokens)
	}

	bad := []string{
		"prod:short",
		"nodivider",
		"UP:abcdefghijklmnop",
		"a:abcdefghijklmnop,a:qrstuvwxyz012345",
	}
	for _, raw := range bad {
		t.Setenv("SIGNPOST_API_KEYS", raw)
		if _, err := Load(); err == nil {
			t.Fatalf("expected error for %q", raw)
		}
	}
}

func TestLoadWebhookSecrets(t *testing.T) {
	clearSignpostEnv(t)
	t.Setenv("SIGNPOST_WEBHOOK_SECRETS", "stripe:stripe-secret-0123456789,github:github-secret-01234567")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("csv load: %v", err)
	}
	if len(cfg.WebhookSecrets["stripe"]) != 1 || len(cfg.WebhookSecrets["github"]) != 1 {
		t.Fatalf("csv secrets = %+v", cfg.WebhookSecrets)
	}

	t.Setenv("SIGNPOST_WEBHOOK_SECRETS", `{"stripe":["old-secret-0123456789","new-secret-0123456789"]}`)
	cfg, err = Load()
	if err != nil {
		t.Fatalf("json load: %v", err)
	}
	if len(cfg.WebhookSecrets["stripe"]) != 2 {
		t.Fatalf("rotation secrets = %+v", cfg.WebhookSecrets)
	}

	t.Setenv("SIGNPOST_WEBHOOK_SECRETS", "")
	t.Setenv("SIGNPOST_WEBHOOK_SECRET", "default-secret-0123456789")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("default load: %v", err)
	}
	if len(cfg.DefaultWebhookSecrets) != 1 || string(cfg.DefaultWebhookSecrets[0]) != "default-secret-0123456789" {
		t.Fatalf("default secret = %+v", cfg.DefaultWebhookSecrets)
	}

	for _, raw := range []string{"stripe:short", "BAD:0123456789abcdef", `{"stripe":[]}`} {
		t.Setenv("SIGNPOST_WEBHOOK_SECRETS", raw)
		t.Setenv("SIGNPOST_WEBHOOK_SECRET", "")
		if _, err := Load(); err == nil {
			t.Fatalf("expected error for %q", raw)
		}
	}
}

func TestLoadValidation(t *testing.T) {
	clearSignpostEnv(t)
	t.Setenv("SIGNPOST_PUBLIC_BASE_URL", "https://sho.rt/")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("base url: %v", err)
	}
	if cfg.PublicBaseURL != "https://sho.rt" {
		t.Fatalf("base url normalized = %q", cfg.PublicBaseURL)
	}

	t.Setenv("SIGNPOST_PUBLIC_BASE_URL", "https://user:pass@sho.rt/path")
	if _, err := Load(); err == nil {
		t.Fatal("expected base URL with credentials/path to fail")
	}
	t.Setenv("SIGNPOST_PUBLIC_BASE_URL", "")

	t.Setenv("SIGNPOST_RATE_ADMIN_PER_MIN", "0")
	if _, err := Load(); err == nil {
		t.Fatal("expected zero rate to fail")
	}
	t.Setenv("SIGNPOST_RATE_ADMIN_PER_MIN", "")
	t.Setenv("SIGNPOST_RATE_ADMIN_BURST", "-1")
	if _, err := Load(); err == nil {
		t.Fatal("expected negative burst to fail")
	}
	t.Setenv("SIGNPOST_RATE_ADMIN_BURST", "")

	t.Setenv("SIGNPOST_MAX_BODY_BYTES", "10")
	if _, err := Load(); err == nil {
		t.Fatal("expected tiny body limit to fail")
	}
	t.Setenv("SIGNPOST_MAX_BODY_BYTES", "")

	t.Setenv("SIGNPOST_LOG_FORMAT", "yaml")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid log format to fail")
	}
	t.Setenv("SIGNPOST_LOG_FORMAT", "text")
	t.Setenv("SIGNPOST_LOG_LEVEL", "debug")
	cfg, err = Load()
	if err != nil || cfg.LogFormat != "text" || cfg.LogLevel.String() != "DEBUG" {
		t.Fatalf("log config = %+v err=%v", cfg, err)
	}
}

func TestLoadTrustProxyAndMetrics(t *testing.T) {
	clearSignpostEnv(t)
	t.Setenv("SIGNPOST_TRUST_PROXY", "true")
	t.Setenv("SIGNPOST_METRICS_PUBLIC", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.TrustProxy || cfg.MetricsPublic {
		t.Fatalf("booleans = %+v", cfg)
	}

	t.Setenv("SIGNPOST_TRUST_PROXY", "definitely")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid boolean to fail")
	}
}
