package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/p1ngu/rmm/internal/store"
)

// Revocation reduces authority only. No grant is created or extended.
func (s *Server) revokeFarmanL4Grant(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.scopeUserID(r) != "" {
		writeErr(w, http.StatusForbidden, "scoped principals cannot manage global L4 grants")
		return
	}
	agentID := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, agentID) {
		return
	}
	grantID := chi.URLParam(r, "grantID")
	var in struct {
		Principal string `json:"principal"`
		Environment string `json:"environment"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid L4 revocation request")
		return
	}
	var extra any
	if dec.Decode(&extra) != io.EOF ||
		strings.TrimSpace(grantID) == "" || len(grantID) > 512 ||
		strings.TrimSpace(in.Principal) == "" || len(in.Principal) > 512 ||
		(in.Environment != "lab" && in.Environment != "development") {
		writeErr(w, http.StatusBadRequest, "invalid L4 revocation scope")
		return
	}
	// A stable authenticated identity distinguishes separate API credentials.
	actor := relayPrincipalOf(r)
	if actor == "" || actor == "unknown" {
		writeErr(w, http.StatusForbidden, "missing authenticated identity")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ok, err := s.store.RevokeL4GrantAudited(ctx, grantID, store.L4GrantScope{
		Principal: in.Principal, DeviceID: agentID, Environment: in.Environment,
	}, actor)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "L4 grant revocation failed")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "active revocable grant not found in scope")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status":"revoked"})
}
