package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/models"
)

// issueFarmanL4DirectGrant is deliberately native-session-only. It delegates
// authority; MCP itself cannot mint or widen its own grant.
func (s *Server) issueFarmanL4DirectGrant(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	actor := actorOf(r)
	if _, err := uuid.Parse(actor); err != nil || s.scopeUserID(r) != "" || roleOf(r) != models.RoleAdmin {
		writeErr(w, http.StatusForbidden, "native administrator session required")
		return
	}
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	var in struct {
		UserID     string `json:"user_id"`
		ClientID   string `json:"client_id"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid direct grant")
		return
	}
	var extra any
	uid, e1 := uuid.Parse(in.UserID)
	cid, e2 := uuid.Parse(in.ClientID)
	if dec.Decode(&extra) != io.EOF || e1 != nil || e2 != nil ||
		uid.String() != in.UserID || cid.String() != in.ClientID ||
		in.TTLMinutes < 1 || in.TTLMinutes > 1440 {
		writeErr(w, http.StatusBadRequest, "invalid direct grant")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	grant, err := s.store.IssueL4DirectGrant(ctx, id, in.UserID, in.ClientID, actor, in.TTLMinutes)
	if err != nil {
		writeErr(w, httpStatusFor(err), "direct grant issuance failed")
		return
	}
	writeJSON(w, http.StatusCreated, grant)
}
