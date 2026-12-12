package api

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// Read-only owner administration: existing native permission middleware,
// unscoped administration, exact principal filter and explicit device target.
func (s *Server) listFarmanL4GrantStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.scopeUserID(r) != "" {
		writeErr(w, http.StatusForbidden, "scoped principals cannot inspect global L4 grants")
		return
	}
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	principal := r.URL.Query().Get("principal")
	if strings.TrimSpace(principal) == "" || len(principal) > 512 {
		writeErr(w, http.StatusBadRequest, "an exact principal identifier is required")
		return
	}
	grants, truncated, err := s.store.ListL4GrantStatuses(r.Context(), principal, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "L4 grant status unavailable")
		return
	}
	env, err := s.store.GetL4Environment(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "L4 device environment unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants, "truncated": truncated, "device_environment": env})
}
