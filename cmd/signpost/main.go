// Command signpost runs the URL shortener and webhook event log.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"signpost/internal/api"
	"signpost/internal/config"
	"signpost/internal/obs"
	"signpost/internal/store"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger := newLogger(cfg)
	slog.SetDefault(logger)

	logger.Info("starting signpost",
		"addr", cfg.Addr,
		"db", cfg.DBPath,
		"public_base_url", cfg.PublicBaseURL,
		"trust_proxy", cfg.TrustProxy,
		"metrics_public", cfg.MetricsPublic,
		"signature_tolerance", cfg.SignatureTolerance.String(),
		"max_body_bytes", cfg.MaxBodyBytes,
		"idempotency_ttl", cfg.IdempotencyTTL.String(),
		"rate_admin_per_min", cfg.RateAdmin.PerMinute,
		"rate_redirect_per_min", cfg.RateRedirect.PerMinute,
		"rate_webhook_per_min", cfg.RateWebhook.PerMinute,
		"api_keys", keyNames(cfg),
		"webhook_sources", sourceNames(cfg),
	)
	if cfg.GeneratedAPIKey != "" {
		logger.Warn("no SIGNPOST_API_KEYS configured: generated a development API key",
			"key_name", "dev", "api_key", cfg.GeneratedAPIKey)
	}
	if cfg.GeneratedWebhookSecret != "" {
		logger.Warn("no webhook secrets configured: generated a development secret for source \"demo\"",
			"source", "demo", "secret", cfg.GeneratedWebhookSecret)
	}
	if cfg.MetricsPublic {
		logger.Warn("metrics endpoint is public; set SIGNPOST_METRICS_PUBLIC=false to require an admin key")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	registry := obs.NewRegistry()
	obs.NewConstantGauge(registry, "signpost_build_info", "Build information.",
		1, obs.Labels{"version": version, "go_version": runtime.Version()})

	srv := api.New(api.Options{
		Config:  cfg,
		Store:   st,
		Logger:  logger,
		Metrics: registry,
		Version: version,
	})

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	go janitor(ctx, logger, st, cfg)

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	logger.Info("listening", "addr", ln.Addr().String())

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(ln) }()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutdown requested")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		_ = httpServer.Close()
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	logger.Info("stopped")
	return nil
}

// janitor periodically removes expired idempotency records. Short link rows are
// kept so expired slugs return a deliberate 410 instead of becoming reusable.
func janitor(ctx context.Context, logger *slog.Logger, st *store.Store, cfg config.Config) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			now := time.Now()
			n, err := st.PurgeIdempotency(runCtx, now.Add(-cfg.IdempotencyTTL), now.Add(-2*time.Minute))
			cancel()
			if err != nil {
				logger.Error("purge idempotency records", "error", err)
				continue
			}
			if n > 0 {
				logger.Info("purged idempotency records", "count", n)
			}
		}
	}
}

func newLogger(cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	var h slog.Handler
	if cfg.LogFormat == "text" {
		h = slog.NewTextHandler(os.Stdout, opts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	return slog.New(h).With("service", "signpost", "version", version)
}

func keyNames(cfg config.Config) []string {
	names := make([]string, 0, len(cfg.APITokens))
	seen := map[string]bool{}
	for _, name := range cfg.APITokens {
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	return names
}

func sourceNames(cfg config.Config) map[string]int {
	out := make(map[string]int, len(cfg.WebhookSecrets))
	for source, secrets := range cfg.WebhookSecrets {
		out[source] = len(secrets)
	}
	return out
}
