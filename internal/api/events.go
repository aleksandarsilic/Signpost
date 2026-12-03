package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"signpost/internal/idgen"
	"signpost/internal/store"
)

type eventSummary struct {
	ID             string    `json:"id"`
	Source         string    `json:"source"`
	Type           string    `json:"type,omitempty"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
	ReceivedAt     time.Time `json:"received_at"`
	RemoteIP       string    `json:"remote_ip,omitempty"`
}

type eventDetail struct {
	eventSummary
	Headers            map[string]string `json:"headers"`
	SignatureTimestamp int64             `json:"signature_timestamp,omitempty"`
	Payload            json.RawMessage   `json:"payload"`
}

func summarizeEvent(e store.Event) eventSummary {
	return eventSummary{
		ID:             e.ID,
		Source:         e.Source,
		Type:           e.Type,
		IdempotencyKey: e.IdempotencyKey,
		ReceivedAt:     e.ReceivedAt,
		RemoteIP:       e.RemoteIP,
	}
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	limit, err := queryInt(r, "limit", 50, 1, 200)
	if err != nil {
		s.writeProblemFields(w, r, http.StatusBadRequest, "invalid query", err.Error(), map[string]string{"limit": err.Error()})
		return
	}
	source := r.URL.Query().Get("source")
	if source != "" && !sourceRE.MatchString(source) {
		s.writeProblemFields(w, r, http.StatusBadRequest, "invalid query", "source is not a valid source name",
			map[string]string{"source": "must match [a-z0-9][a-z0-9_-]{1,63}"})
		return
	}
	before := r.URL.Query().Get("before")
	if before != "" && !idgen.Valid(before) {
		s.writeProblemFields(w, r, http.StatusBadRequest, "invalid query", "before is not a valid event cursor",
			map[string]string{"before": "must be an event ID returned by this API"})
		return
	}

	events, more, err := s.store.ListEvents(r.Context(), source, before, limit)
	if err != nil {
		s.internalError(w, r, "list events", err)
		return
	}
	out := make([]eventSummary, 0, len(events))
	for _, e := range events {
		out = append(out, summarizeEvent(e))
	}
	var next *string
	if more && len(events) > 0 {
		cursor := events[len(events)-1].ID
		next = &cursor
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"events":      out,
		"count":       len(out),
		"next_cursor": next,
	})
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !idgen.Valid(id) {
		s.writeProblem(w, r, http.StatusBadRequest, "invalid event id", "Event IDs are 26-character Crockford base32 strings.")
		return
	}
	event, err := s.store.GetEvent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.writeProblem(w, r, http.StatusNotFound, "not found", "No event with that ID exists.")
		return
	}
	if err != nil {
		s.internalError(w, r, "get event", err)
		return
	}

	detail := eventDetail{
		eventSummary:       summarizeEvent(event),
		Headers:            event.Headers,
		SignatureTimestamp: event.SignatureTimestamp,
		Payload:            json.RawMessage(event.Payload),
	}
	s.writeJSON(w, http.StatusOK, detail)
}
