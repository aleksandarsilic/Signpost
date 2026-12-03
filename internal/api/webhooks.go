package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"signpost/internal/idgen"
	"signpost/internal/obs"
	"signpost/internal/store"
	"signpost/internal/webhooksig"
)

type webhookResponse struct {
	ID         string    `json:"id"`
	Source     string    `json:"source"`
	Type       string    `json:"type,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
	Duplicate  bool      `json:"duplicate"`
}

func (s *Server) receiveWebhook(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	metricSource := s.sourceLabel(source)
	if !sourceRE.MatchString(source) {
		s.met.webhookEvents.Inc(obs.Labels{"source": "unknown", "result": "unknown_source"})
		s.writeProblem(w, r, http.StatusNotFound, "unknown webhook source", "The webhook source path segment is invalid.")
		return
	}

	secrets := s.secretsFor(source)
	if len(secrets) == 0 {
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "unconfigured"})
		s.writeProblem(w, r, http.StatusServiceUnavailable, "source not configured",
			"This webhook source has no signing secret configured.")
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}

	ts, err := s.verifier.Verify(body, r.Header.Get("X-Signpost-Signature"), secrets)
	if err != nil {
		reason := webhooksig.Reason(err)
		s.met.sigFailures.Inc(obs.Labels{"source": metricSource, "reason": reason})
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "invalid_signature"})
		obs.Logger(r.Context()).Warn("webhook signature rejected",
			"source", source,
			"reason", reason,
			"error", err,
			"ip", s.clientIP(r),
		)
		s.writeProblem(w, r, http.StatusUnauthorized, "invalid signature", "Webhook signature verification failed.")
		return
	}

	if len(body) == 0 || !json.Valid(body) {
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "invalid_payload"})
		s.writeProblem(w, r, http.StatusBadRequest, "invalid payload", "Webhook payloads must be non-empty JSON.")
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey == "" {
		if eventID := strings.TrimSpace(r.Header.Get("X-Event-ID")); eventID != "" {
			idemKey = "evt:" + eventID
		}
	}
	if idemKey != "" && !validIdempotencyKey(idemKey) {
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "invalid_payload"})
		s.writeProblem(w, r, http.StatusBadRequest, "invalid idempotency key",
			"Idempotency-Key must be 1-255 visible ASCII characters.")
		return
	}

	eventType := strings.TrimSpace(r.Header.Get("X-Event-Type"))
	if eventType == "" {
		eventType = extractEventType(body)
	}
	if len(eventType) > 128 {
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "invalid_payload"})
		s.writeProblem(w, r, http.StatusBadRequest, "invalid event type", "Event type must be at most 128 characters.")
		return
	}

	now := s.now().UTC().Truncate(time.Millisecond)
	event := store.Event{
		ID:                 idgen.New(now),
		Source:             source,
		Type:               eventType,
		IdempotencyKey:     idemKey,
		Payload:            body,
		Headers:            curatedHeaders(r),
		SignatureTimestamp: ts,
		ReceivedAt:         now,
		RemoteIP:           s.clientIP(r),
	}
	stored, duplicate, err := s.store.InsertEvent(r.Context(), event)
	if err != nil {
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "error"})
		s.internalError(w, r, "store webhook event", err)
		return
	}

	w.Header().Set("Location", "/api/v1/events/"+stored.ID)
	if duplicate {
		s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "duplicate"})
		obs.Logger(r.Context()).Info("webhook duplicate ignored",
			"source", source,
			"event_id", stored.ID,
			"idempotency_key", truncate(idemKey, 64),
			"ip", s.clientIP(r),
		)
		s.writeJSON(w, http.StatusOK, webhookResponse{
			ID: stored.ID, Source: stored.Source, Type: stored.Type,
			ReceivedAt: stored.ReceivedAt, Duplicate: true,
		})
		return
	}

	s.met.webhookEvents.Inc(obs.Labels{"source": metricSource, "result": "stored"})
	obs.Logger(r.Context()).Info("webhook stored",
		"source", source,
		"event_id", stored.ID,
		"event_type", truncate(stored.Type, 128),
		"bytes", len(body),
		"ip", s.clientIP(r),
	)
	s.writeJSON(w, http.StatusAccepted, webhookResponse{
		ID: stored.ID, Source: stored.Source, Type: stored.Type,
		ReceivedAt: stored.ReceivedAt, Duplicate: false,
	})
}

func extractEventType(body []byte) string {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return ""
	}
	for _, key := range []string{"type", "event", "event_type"} {
		if v, ok := obj[key].(string); ok {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}
