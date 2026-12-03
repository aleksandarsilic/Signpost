package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"signpost/internal/obs"
)

type problemBody struct {
	Type      string            `json:"type"`
	Title     string            `json:"title"`
	Status    int               `json:"status"`
	Detail    string            `json:"detail,omitempty"`
	Instance  string            `json:"instance,omitempty"`
	RequestID string            `json:"request_id,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
}

func (s *Server) writeProblem(w http.ResponseWriter, r *http.Request, status int, title, detail string) {
	s.writeProblemFields(w, r, status, title, detail, nil)
}

func (s *Server) writeProblemFields(w http.ResponseWriter, r *http.Request, status int, title, detail string, fields map[string]string) {
	body := problemBody{
		Type:      "about:blank",
		Title:     title,
		Status:    status,
		Detail:    detail,
		Instance:  r.URL.Path,
		RequestID: obs.RequestID(r.Context()),
		Fields:    fields,
	}
	writeJSON(w, status, body, "application/problem+json; charset=utf-8")
}

func writeJSON(w http.ResponseWriter, status int, v any, contentType string) {
	b, err := json.Marshal(v)
	if err != nil {
		// All response types are marshalable; a failure here is a programming
		// error. Fall back to a minimal, valid problem response.
		http.Error(w, `{"title":"internal error","status":500}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	writeJSON(w, status, v, "application/json; charset=utf-8")
}

// readBody reads a request body subject to the MaxBytesReader installed by the
// bodyLimit middleware, converting overflow and read failures into problems.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.writeProblem(w, r, http.StatusRequestEntityTooLarge, "payload too large",
				fmt.Sprintf("Request body exceeds the %d byte limit.", s.cfg.MaxBodyBytes))
			return nil, false
		}
		s.writeProblem(w, r, http.StatusBadRequest, "invalid request body", "The request body could not be read.")
		return nil, false
	}
	return body, true
}

func decodeJSON[T any](r io.Reader) (T, error) {
	var v T
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return v, fmt.Errorf("body must contain exactly one JSON object")
	}
	return v, nil
}
