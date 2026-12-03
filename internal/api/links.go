package api

import (
	"bytes"
	"errors"
	"net/http"
	"time"

	"signpost/internal/obs"
	"signpost/internal/store"
)

type createLinkRequest struct {
	URL       string     `json:"url"`
	Slug      string     `json:"slug,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type linkResponse struct {
	Slug      string     `json:"slug"`
	URL       string     `json:"url"`
	ShortURL  string     `json:"short_url"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedBy string     `json:"created_by"`
	Hits      int64      `json:"hits"`
	LastHitAt *time.Time `json:"last_hit_at"`
	Expired   bool       `json:"expired"`
}

func (s *Server) linkJSON(l store.Link, r *http.Request) linkResponse {
	return linkResponse{
		Slug:      l.Slug,
		URL:       l.URL,
		ShortURL:  s.baseURL(r) + "/" + l.Slug,
		CreatedAt: l.CreatedAt,
		ExpiresAt: l.ExpiresAt,
		CreatedBy: l.CreatedBy,
		Hits:      l.Hits,
		LastHitAt: l.LastHitAt,
		Expired:   l.Expired(s.now()),
	}
}

func (s *Server) createLink(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		s.met.linksCreated.Inc(obs.Labels{"result": "invalid"})
		return
	}
	req, err := decodeJSON[createLinkRequest](bytes.NewReader(body))
	if err != nil {
		s.met.linksCreated.Inc(obs.Labels{"result": "invalid"})
		s.writeProblem(w, r, http.StatusBadRequest, "invalid JSON", err.Error())
		return
	}

	fields := map[string]string{}
	target, err := validateTarget(req.URL)
	if err != nil {
		fields["url"] = err.Error()
	}
	customSlug := req.Slug != ""
	if customSlug {
		if err := validateSlug(req.Slug); err != nil {
			fields["slug"] = err.Error()
		}
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	if req.ExpiresAt != nil && !req.ExpiresAt.After(now) {
		fields["expires_at"] = "must be in the future"
	}
	if len(fields) > 0 {
		s.met.linksCreated.Inc(obs.Labels{"result": "invalid"})
		s.writeProblemFields(w, r, http.StatusUnprocessableEntity, "invalid link", "One or more fields are invalid.", fields)
		return
	}

	var created store.Link
	success := false
	for attempt := 0; attempt < 5; attempt++ {
		slug := req.Slug
		if !customSlug {
			slug, err = newSlug()
			if err != nil {
				s.internalError(w, r, "generate slug", err)
				return
			}
		}
		l := store.Link{
			Slug:      slug,
			URL:       target,
			CreatedAt: now,
			ExpiresAt: req.ExpiresAt,
			CreatedBy: obs.APIKeyName(r.Context()),
		}
		err = s.store.CreateLink(r.Context(), l)
		if err == nil {
			created = l
			success = true
			break
		}
		if errors.Is(err, store.ErrConflict) {
			if customSlug {
				s.met.linksCreated.Inc(obs.Labels{"result": "conflict"})
				s.writeProblem(w, r, http.StatusConflict, "slug taken", "The requested slug is already in use.")
				return
			}
			continue
		}
		s.internalError(w, r, "create link", err)
		return
	}
	if !success {
		s.met.linksCreated.Inc(obs.Labels{"result": "error"})
		s.writeProblem(w, r, http.StatusInternalServerError, "internal error", "Could not allocate a unique slug.")
		return
	}

	s.met.linksCreated.Inc(obs.Labels{"result": "ok"})
	obs.Logger(r.Context()).Info("link created",
		"slug", created.Slug,
		"expires_at", created.ExpiresAt,
		"api_key", created.CreatedBy,
	)
	w.Header().Set("Location", "/api/v1/links/"+created.Slug)
	s.writeJSON(w, http.StatusCreated, s.linkJSON(created, r))
}

func (s *Server) listLinks(w http.ResponseWriter, r *http.Request) {
	limit, err := queryInt(r, "limit", 50, 1, 200)
	if err != nil {
		s.writeProblemFields(w, r, http.StatusBadRequest, "invalid query", err.Error(), map[string]string{"limit": err.Error()})
		return
	}
	links, err := s.store.ListLinks(r.Context(), limit)
	if err != nil {
		s.internalError(w, r, "list links", err)
		return
	}
	out := make([]linkResponse, 0, len(links))
	for _, l := range links {
		out = append(out, s.linkJSON(l, r))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"links": out, "count": len(out)})
}

func (s *Server) getLink(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if !slugRE.MatchString(slug) {
		s.writeProblem(w, r, http.StatusNotFound, "not found", "No link with that slug exists.")
		return
	}
	l, err := s.store.GetLink(r.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		s.writeProblem(w, r, http.StatusNotFound, "not found", "No link with that slug exists.")
		return
	}
	if err != nil {
		s.internalError(w, r, "get link", err)
		return
	}
	s.writeJSON(w, http.StatusOK, s.linkJSON(l, r))
}

func (s *Server) deleteLink(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	err := s.store.DeleteLink(r.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		s.met.linksDeleted.Inc(obs.Labels{"result": "not_found"})
		s.writeProblem(w, r, http.StatusNotFound, "not found", "No link with that slug exists.")
		return
	}
	if err != nil {
		s.internalError(w, r, "delete link", err)
		return
	}
	s.met.linksDeleted.Inc(obs.Labels{"result": "ok"})
	obs.Logger(r.Context()).Info("link deleted", "slug", slug, "api_key", obs.APIKeyName(r.Context()))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if !slugRE.MatchString(slug) {
		s.met.redirects.Inc(obs.Labels{"result": "not_found"})
		s.writeProblem(w, r, http.StatusNotFound, "not found", "This short link does not exist.")
		return
	}

	target, err := s.store.HitLink(r.Context(), slug, s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.met.redirects.Inc(obs.Labels{"result": "not_found"})
		s.writeProblem(w, r, http.StatusNotFound, "not found", "This short link does not exist.")
		return
	case errors.Is(err, store.ErrExpired):
		s.met.redirects.Inc(obs.Labels{"result": "expired"})
		s.writeProblem(w, r, http.StatusGone, "link expired", "This short link has expired.")
		return
	case err != nil:
		s.met.redirects.Inc(obs.Labels{"result": "error"})
		s.internalError(w, r, "resolve link", err)
		return
	}

	s.met.redirects.Inc(obs.Labels{"result": "ok"})
	w.Header().Set("Location", target)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
	w.WriteHeader(http.StatusFound)
}
