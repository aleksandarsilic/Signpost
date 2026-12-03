package obs

import (
	"context"
	"log/slog"
)

type contextKey int

const (
	loggerKey contextKey = iota
	requestIDKey
	routeKey
	apiKeyKey
	eventIDKey
)

// WithLogger stores a request-scoped logger.
func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey, l)
}

// Logger returns the request-scoped logger, or slog.Default.
func Logger(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(loggerKey).(*slog.Logger); ok && l != nil {
		return l
	}
	return slog.Default()
}

// WithRequestID stores a request ID.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestID returns the request ID, if any.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// WithRoute stores a mutable route label holder. The router writes the route
// pattern into it after selecting a handler, so outer middleware can label
// metrics with a bounded route name rather than the raw path.
func WithRoute(ctx context.Context) (context.Context, *string) {
	label := new(string)
	return context.WithValue(ctx, routeKey, label), label
}

// SetRoute records the selected route pattern.
func SetRoute(ctx context.Context, route string) {
	if label, ok := ctx.Value(routeKey).(*string); ok {
		*label = route
	}
}

// Route returns the selected route pattern, or "unmatched".
func Route(ctx context.Context) string {
	if label, ok := ctx.Value(routeKey).(*string); ok && *label != "" {
		return *label
	}
	return "unmatched"
}

// WithAPIKeyName stores the authenticated API key name.
func WithAPIKeyName(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, apiKeyKey, name)
}

// APIKeyName returns the authenticated API key name, or "".
func APIKeyName(ctx context.Context) string {
	name, _ := ctx.Value(apiKeyKey).(string)
	return name
}

// WithEventID stores the event ID created by a webhook request.
func WithEventID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, eventIDKey, id)
}

// EventID returns the event ID, or "".
func EventID(ctx context.Context) string {
	id, _ := ctx.Value(eventIDKey).(string)
	return id
}
